use std::{
    fmt,
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use phantom_net::{
    http1::Http1Body,
    http2::Http2Body,
    http3::Http3Body,
    proxy::{DigestAuthError, DigestResponseAuthentication, HttpConnectError},
};

use crate::{
    HttpProtocol, OrderedResponseHeaders, RequestError, ResponseTrailers,
    authority::RequestOrigin,
    content_coding::{ContentDecoder, Pump},
    timeout::{ResponseTimeouts, TimeoutBudget},
};

/// Bounds ready wire frames that produce no decoded data in one body poll.
const MAXIMUM_DECODING_PUMPS: usize = 8;

/// Read a response body frame by frame or collect it with a byte limit.
///
/// [`ResponseExt`](crate::ResponseExt) collects a whole response under the
/// client's body limit. Frame polling and [`Self::collect_with_limit`] do not
/// use that limit.
///
/// See [Requests and responses](crate::guide::requests_and_responses) for
/// examples of reading bytes, text, JSON, and streaming data.
///
/// `ResponseBody` implements [`http_body::Body`] with [`RequestError`] as its
/// error. Use [`Self::collect_with_limit`] to collect the data into a buffer.
/// Dropping an incomplete body follows the protocol's cancellation rules
/// and the connection driver's cleanup limits.
///
/// # Frame errors
///
/// A frame error is a [`RequestError`] with kind:
///
/// - [`Timeout`](crate::RequestErrorKind::Timeout) when the request's
///   [`read_idle`](crate::RequestTimeouts::read_idle) or
///   [`total`](crate::RequestTimeouts::total) limit elapses;
/// - [`ContentDecoding`](crate::RequestErrorKind::ContentDecoding) or
///   [`ResponseBodyLimit`](crate::RequestErrorKind::ResponseBodyLimit) when
///   content decoding is enabled and the coded data is rejected or exceeds
///   its decoded-byte cap;
/// - [`Transfer`](crate::RequestErrorKind::Transfer) when a shared encoded-byte
///   cap or the transfer pacer fails;
/// - [`Http1`](crate::RequestErrorKind::Http1),
///   [`Http2`](crate::RequestErrorKind::Http2), or
///   [`Http3`](crate::RequestErrorKind::Http3) when the transport fails;
/// - [`RequestBody`](crate::RequestErrorKind::RequestBody) when a request
///   body still uploading after an early response head fails; or
/// - [`Proxy`](crate::RequestErrorKind::Proxy) when Digest response
///   authentication in the head or trailers fails;
/// - [`RuntimeUnavailable`](crate::RequestErrorKind::RuntimeUnavailable) or
///   [`InvalidTimeout`](crate::RequestErrorKind::InvalidTimeout) when a
///   configured timeout cannot be armed.
///
/// # Examples
///
/// ```no_run
/// use http_body_util::BodyExt;
/// use phantom::{Client, HttpProtocol, RequestError};
///
/// async fn count_bytes(client: &Client) -> Result<usize, RequestError> {
///     let response = client.get_with_protocol(HttpProtocol::Http2, "https://example.com/")?.send().await?;
///     let mut body = response.into_body();
///     let mut received = 0;
///     while let Some(frame) = body.frame().await {
///         if let Ok(data) = frame?.into_data() {
///             received += data.len();
///         }
///     }
///     Ok(received)
/// }
/// ```
#[must_use = "response bodies must be read or deliberately dropped"]
pub struct ResponseBody {
    diagnostics: phantom_net::request_diagnostics::PhaseObservation,
    inner: Option<ResponseBodyInner>,
    timeouts: Option<ResponseTimeouts>,
    content: Option<ContentState>,
    held_trailers: Option<HeaderMap>,
    staged_trailers: Option<OrderedResponseHeaders>,
    trailers: ResponseTrailers,
    origin: Option<RequestOrigin>,
    proxy_authentication: Option<(DigestResponseAuthentication, HttpProtocol)>,
    /// The most bytes a `ResponseExt` reading method collects.
    read_limit: usize,
    transfer: Option<Box<phantom_net::TransferStream>>,
    // Release shutdown admission after synchronous transport teardown on Drop.
    activity: Option<crate::session::lifecycle::Activity>,
}

/// Opt-in content decoding applied above the wire body.
enum ContentState {
    Decode(Box<ContentDecoder>),
    /// The coding chain was rejected; the first poll reports it.
    Reject(RequestError),
}

enum ResponseBodyInner {
    Http1(Http1Body),
    Http2(Http2Body),
    Http3(Http3Body),
}

impl ResponseBody {
    /// Returns retained trailers without reading the body.
    ///
    /// Completion requires polling end-of-body after content decoding and
    /// proxy response authentication, including after a final DATA or trailer
    /// frame. Values remain owned by this body.
    #[must_use]
    pub const fn trailers(&self) -> &ResponseTrailers {
        &self.trailers
    }

    /// Consumes this body and returns its retained trailers.
    ///
    /// An unfinished body is abandoned and returns [`ResponseTrailers::Unavailable`].
    /// This method never reads or drains the body.
    #[must_use]
    pub fn into_trailers(mut self) -> ResponseTrailers {
        match std::mem::replace(&mut self.trailers, ResponseTrailers::Unavailable) {
            ResponseTrailers::Pending => ResponseTrailers::Unavailable,
            trailers => trailers,
        }
    }

    pub(crate) const fn read_limit(&self) -> usize {
        self.read_limit
    }

    pub(crate) fn set_read_limit(&mut self, limit: usize) {
        self.read_limit = limit;
    }

    pub(crate) fn apply_transfer(&mut self, control: crate::TransferControl) {
        if self.transfer.is_none() {
            self.transfer = Some(Box::new(phantom_net::TransferStream::new(
                control,
                crate::TransferDirection::Download,
            )));
        }
    }

    pub(crate) fn retain_activity(&mut self, activity: crate::session::lifecycle::Activity) {
        self.activity = Some(activity);
    }

    /// Collects the body, accepting up to `maximum_bytes` of data.
    ///
    /// Trailers are consumed and discarded. If the data exceeds
    /// `maximum_bytes`, the body is dropped immediately so the selected
    /// protocol can cancel the incomplete stream. With content decoding,
    /// `maximum_bytes` counts decoded bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`RequestError`] with kind
    /// [`ResponseBodyLimit`](crate::RequestErrorKind::ResponseBodyLimit) when
    /// the data exceeds `maximum_bytes`, or any frame error listed on
    /// [`ResponseBody`].
    pub async fn collect_with_limit(mut self, maximum_bytes: usize) -> Result<Bytes, RequestError> {
        self.collect_remaining_with_limit(maximum_bytes).await
    }

    pub(crate) async fn collect_remaining_with_limit(
        &mut self,
        maximum_bytes: usize,
    ) -> Result<Bytes, RequestError> {
        let mut collected = BytesMut::new();
        let mut length = 0usize;

        while let Some(frame) = poll_fn(|context| self.poll_frame_observed(context, false)).await {
            let frame = frame?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            length = match checked_body_length(length, data.len(), maximum_bytes) {
                Ok(length) => length,
                Err(error) => {
                    self.diagnostics.finish(crate::RequestTimingOutcome::Failed);
                    self.close();
                    return Err(self.error_with_origin(error));
                }
            };
            if collected.is_empty() && !data.is_empty() {
                collected = first_body_chunk(data);
            } else {
                if collected.len() >= 64 * 1024
                    && data.len() > collected.capacity() - collected.len()
                    && let Some(total) =
                        bounded_body_capacity(length, self.body_size_hint().exact(), maximum_bytes)
                {
                    // Only trust a bounded exact hint after the peer has delivered a full block.
                    collected.reserve(total - collected.len());
                }
                collected.extend_from_slice(&data);
            }
        }

        Ok(collected.freeze())
    }

    pub(crate) fn finish_diagnostics_if_empty(&mut self) {
        if self.diagnostics.is_retained() && self.is_end_stream() {
            self.diagnostics
                .finish(crate::RequestTimingOutcome::Completed);
        }
    }

    pub(crate) fn authenticate_proxy(
        &mut self,
        authentication: DigestResponseAuthentication,
        protocol: HttpProtocol,
    ) -> Result<(), RequestError> {
        if self.is_end_stream() {
            let result = authentication
                .finish()
                .map_err(|error| Self::proxy_authentication_error(protocol, error));
            if result.is_err() {
                self.diagnostics.finish(crate::RequestTimingOutcome::Failed);
            }
            return result;
        }
        self.proxy_authentication = Some((authentication, protocol));
        Ok(())
    }

    fn proxy_authentication_error(protocol: HttpProtocol, error: DigestAuthError) -> RequestError {
        let error = HttpConnectError::Digest(error);
        match protocol {
            HttpProtocol::Http2 => {
                RequestError::http2(phantom_net::http2::Http2TlsError::Proxy(error))
            }
            HttpProtocol::Http1 | HttpProtocol::Http3 => {
                RequestError::http1(phantom_net::http1::Http1TlsError::Proxy(error))
            }
        }
    }

    pub(crate) fn http1(body: Http1Body) -> Self {
        Self {
            transfer: None,
            activity: None,
            diagnostics: phantom_net::request_diagnostics::PhaseObservation::begin(
                crate::RequestTimingPhase::ResponseBody,
                Some(http::Version::HTTP_11),
            ),
            inner: Some(ResponseBodyInner::Http1(body)),
            timeouts: None,
            content: None,
            held_trailers: None,
            staged_trailers: None,
            trailers: ResponseTrailers::Pending,
            origin: None,
            proxy_authentication: None,
            read_limit: crate::DEFAULT_RESPONSE_BODY_LIMIT,
        }
    }

    pub(crate) fn http1_with_guard<T>(mut body: Http1Body, guard: T) -> Self
    where
        T: Send + Sync + 'static,
    {
        body.retain_until_stream_complete(guard);
        Self::http1(body)
    }

    pub(crate) fn http2(body: Http2Body) -> Self {
        Self {
            transfer: None,
            activity: None,
            diagnostics: phantom_net::request_diagnostics::PhaseObservation::begin(
                crate::RequestTimingPhase::ResponseBody,
                Some(http::Version::HTTP_2),
            ),
            inner: Some(ResponseBodyInner::Http2(body)),
            timeouts: None,
            content: None,
            held_trailers: None,
            staged_trailers: None,
            trailers: ResponseTrailers::Pending,
            origin: None,
            proxy_authentication: None,
            read_limit: crate::DEFAULT_RESPONSE_BODY_LIMIT,
        }
    }

    pub(crate) fn http2_with_guard<T>(mut body: Http2Body, guard: T) -> Self
    where
        T: Send + Sync + 'static,
    {
        body.retain_until_stream_complete(guard);
        Self::http2(body)
    }

    pub(crate) fn http3(body: Http3Body) -> Self {
        Self {
            transfer: None,
            activity: None,
            diagnostics: phantom_net::request_diagnostics::PhaseObservation::begin(
                crate::RequestTimingPhase::ResponseBody,
                Some(http::Version::HTTP_3),
            ),
            inner: Some(ResponseBodyInner::Http3(body)),
            timeouts: None,
            content: None,
            held_trailers: None,
            staged_trailers: None,
            trailers: ResponseTrailers::Pending,
            origin: None,
            proxy_authentication: None,
            read_limit: crate::DEFAULT_RESPONSE_BODY_LIMIT,
        }
    }

    pub(crate) fn http3_with_guard<T>(mut body: Http3Body, guard: T) -> Self
    where
        T: Send + 'static,
    {
        body.retain_until_stream_cleanup(guard);
        Self::http3(body)
    }

    pub(crate) fn set_origin(&mut self, origin: RequestOrigin) {
        self.origin = Some(origin);
    }

    fn error_with_origin(&self, error: RequestError) -> RequestError {
        match &self.origin {
            Some(origin) => error.with_origin(origin.clone()),
            None => error,
        }
    }

    /// Decodes the remaining wire body through `decoder`.
    pub(crate) fn decode_content(&mut self, decoder: ContentDecoder) {
        self.content = Some(ContentState::Decode(Box::new(decoder)));
    }

    /// Fails the first body poll with `error` and cancels the wire body.
    pub(crate) fn reject_content(&mut self, error: RequestError) {
        self.content = Some(ContentState::Reject(error));
    }

    /// Drops the wire body so the selected protocol cancels an incomplete stream.
    fn close(&mut self) {
        self.trailers = ResponseTrailers::Unavailable;
        self.staged_trailers.take();
        self.clear_stream();
    }

    fn clear_stream(&mut self) {
        self.inner.take();
        self.transfer.take();
        self.timeouts.take();
        self.content.take();
        self.held_trailers.take();
        self.proxy_authentication.take();
    }

    fn poll_decoded_frame(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        for _ in 0..MAXIMUM_DECODING_PUMPS {
            if let Some(timeouts) = self.timeouts.as_mut()
                && let Poll::Ready(error) = timeouts.poll_total_expired(context)
            {
                self.close();
                return Poll::Ready(Some(Err(error)));
            }

            let Some(ContentState::Decode(decoder)) = self.content.as_mut() else {
                return Poll::Ready(None);
            };
            match decoder.pump() {
                Err(error) => {
                    self.diagnostics.finish(crate::RequestTimingOutcome::Failed);
                    self.close();
                    return Poll::Ready(Some(Err(error)));
                }
                Ok(Pump::Data(data)) => {
                    // Decoded output counts as body activity, and buffered
                    // high-ratio input must not outrun the total deadline.
                    if let Some(timeouts) = self.timeouts.as_mut() {
                        let expired = match timeouts.record_activity() {
                            Err(error) => Some(error),
                            Ok(()) => match timeouts.poll_expired(context) {
                                Poll::Ready(error) => Some(error),
                                Poll::Pending => None,
                            },
                        };
                        if let Some(error) = expired {
                            self.close();
                            return Poll::Ready(Some(Err(error)));
                        }
                    }
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Ok(Pump::Finished) => return self.finish_decoding(context),
                Ok(Pump::NeedInput) => {}
                Ok(Pump::Yield) => return self.yield_decoding(context),
            }

            let protocol = self.protocol();
            let frame = match self.poll_wire_frame(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(error))) => {
                    self.close();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(frame) => frame,
            };
            let Some(ContentState::Decode(decoder)) = self.content.as_mut() else {
                return Poll::Ready(None);
            };
            match frame {
                None => decoder.end_input(),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(_) if self.held_trailers.is_some() => {
                        self.close();
                        return Poll::Ready(Some(Err(RequestError::content_decoding(
                            protocol,
                            "response body produced data after its trailers",
                            None,
                        ))));
                    }
                    Ok(data) => decoder.push(data),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            self.held_trailers = Some(trailers);
                        }
                    }
                },
                Some(Err(error)) => {
                    self.close();
                    return Poll::Ready(Some(Err(error)));
                }
            }
        }

        self.yield_decoding(context)
    }

    /// No returned data satisfies idle while buffered decoding yields.
    fn yield_decoding(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        if let Some(ContentState::Decode(decoder)) = self.content.as_ref()
            && decoder.is_finished()
        {
            return self.finish_decoding(context);
        }

        if let Some(timeouts) = self.timeouts.as_mut()
            && let Poll::Ready(error) = timeouts.poll_expired(context)
        {
            self.close();
            return Poll::Ready(Some(Err(error)));
        }

        context.waker().wake_by_ref();
        Poll::Pending
    }

    fn finish_decoding(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        if let Some(timeouts) = self.timeouts.as_mut()
            && let Poll::Ready(error) = timeouts.poll_total_expired(context)
        {
            self.close();
            return Poll::Ready(Some(Err(error)));
        }

        let trailers = self.held_trailers.take();
        let proxy_authentication = self.proxy_authentication.take();
        self.clear_stream();
        self.proxy_authentication = proxy_authentication;
        Poll::Ready(trailers.map(|trailers| Ok(Frame::trailers(trailers))))
    }

    const fn protocol(&self) -> HttpProtocol {
        match self.inner {
            Some(ResponseBodyInner::Http2(_)) => HttpProtocol::Http2,
            Some(ResponseBodyInner::Http3(_)) => HttpProtocol::Http3,
            Some(ResponseBodyInner::Http1(_)) | None => HttpProtocol::Http1,
        }
    }

    fn poll_wire_frame(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        let mut transfer = self.transfer.take();
        let protocol = self.protocol();
        let frame = match transfer.as_mut() {
            Some(transfer) => transfer.poll_frame(
                context,
                |cx| self.poll_wire_frame_uncontrolled(cx),
                |error| RequestError::transfer(protocol, error),
            ),
            None => self.poll_wire_frame_uncontrolled(context),
        };
        let controlled = transfer.is_some();
        self.transfer = transfer;
        if controlled && let Some(timeouts) = self.timeouts.as_mut() {
            // A deliberate pacing wait does not consume the next network-idle
            // interval. It must still respect the fixed total deadline.
            let error = if matches!(frame, Poll::Ready(Some(Ok(_)))) {
                timeouts.record_activity().err()
            } else {
                None
            };
            let error = error.or_else(|| match timeouts.poll_total_expired(context) {
                Poll::Ready(error) => Some(error),
                Poll::Pending => None,
            });
            if let Some(error) = error {
                self.close();
                return Poll::Ready(Some(Err(error)));
            }
        }
        frame
    }

    fn poll_wire_frame_uncontrolled(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        let result = match self.inner.as_mut() {
            Some(ResponseBodyInner::Http1(body)) => Pin::new(body)
                .poll_frame(context)
                .map(|frame| frame.map(|result| result.map_err(RequestError::http1_body))),
            Some(ResponseBodyInner::Http2(body)) => Pin::new(body)
                .poll_frame(context)
                .map(|frame| frame.map(|result| result.map_err(RequestError::http2_body))),
            Some(ResponseBodyInner::Http3(body)) => Pin::new(body)
                .poll_frame(context)
                .map(|frame| frame.map(|result| result.map_err(RequestError::http3_body))),
            None => Poll::Ready(None),
        };
        match result {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.trailers_ref().is_some() {
                    self.staged_trailers = match self.inner.as_mut() {
                        Some(ResponseBodyInner::Http1(body)) => body.take_received_trailers(),
                        Some(ResponseBodyInner::Http2(body)) => body.take_received_trailers(),
                        Some(ResponseBodyInner::Http3(body)) => body.take_received_trailers(),
                        None => None,
                    };
                    if self.staged_trailers.is_none() {
                        self.trailers = ResponseTrailers::Unavailable;
                    }
                }
                if let Some(timeouts) = self.timeouts.as_mut() {
                    // Ready data can satisfy the idle limit, but cannot
                    // extend the fixed deadline while waiting in a buffer.
                    let error = match timeouts.record_activity() {
                        Err(error) => Some(error),
                        Ok(()) => match timeouts.poll_total_expired(context) {
                            Poll::Ready(error) => Some(error),
                            Poll::Pending => None,
                        },
                    };
                    if let Some(error) = error {
                        self.close();
                        return Poll::Ready(Some(Err(error)));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(frame) => {
                // Decoding keeps its deadlines until buffered input is drained.
                if self.content.is_none()
                    && (frame.is_none() || frame.as_ref().is_some_and(Result::is_err))
                {
                    self.timeouts.take();
                }
                Poll::Ready(frame)
            }
            Poll::Pending => {
                if let Some(timeouts) = self.timeouts.as_mut()
                    && let Poll::Ready(error) = timeouts.poll_expired(context)
                {
                    tracing::debug!(
                        timeout_phase = error.timeout_phase().map(crate::TimeoutPhase::trace_name),
                        "response body timed out"
                    );
                    self.inner.take();
                    self.timeouts.take();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Pending
            }
        }
    }

    pub(crate) fn apply_timeouts(
        &mut self,
        budget: TimeoutBudget,
        protocol: HttpProtocol,
    ) -> Result<(), RequestError> {
        if !self.is_end_stream() {
            self.timeouts = budget
                .response_body(protocol)
                .map_err(|error| self.error_with_origin(error))?;
        }
        Ok(())
    }
}

fn bounded_body_capacity(received: usize, remaining: Option<u64>, limit: usize) -> Option<usize> {
    let total = received.checked_add(usize::try_from(remaining?).ok()?)?;
    (total <= limit.min(1024 * 1024)).then_some(total)
}

fn first_body_chunk(data: Bytes) -> BytesMut {
    // Avoid pinning a large transport buffer for a short response.
    match data.try_into_mut() {
        Ok(chunk) if chunk.capacity() <= chunk.len().saturating_mul(2) => chunk,
        Ok(chunk) => BytesMut::from(chunk.as_ref()),
        Err(shared) => BytesMut::from(shared.as_ref()),
    }
}

fn checked_body_length(
    current: usize,
    additional: usize,
    maximum: usize,
) -> Result<usize, RequestError> {
    current
        .checked_add(additional)
        .filter(|length| *length <= maximum)
        .ok_or_else(RequestError::response_body_limit)
}

impl fmt::Debug for ResponseBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            Some(ResponseBodyInner::Http1(body)) => {
                formatter.debug_tuple("Http1").field(body).finish()
            }
            Some(ResponseBodyInner::Http2(body)) => {
                formatter.debug_tuple("Http2").field(body).finish()
            }
            Some(ResponseBodyInner::Http3(body)) => {
                formatter.debug_tuple("Http3").field(body).finish()
            }
            None => formatter.write_str("Closed"),
        }
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = RequestError;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.get_mut().poll_frame_observed(context, true)
    }

    fn is_end_stream(&self) -> bool {
        self.end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body_size_hint()
    }
}

impl ResponseBody {
    fn poll_frame_observed(
        &mut self,
        context: &mut Context<'_>,
        finish_on_last_frame: bool,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        let this = self;
        let frame = this.poll_frame_inner(context);
        if matches!(frame, Poll::Ready(None)) && matches!(this.trailers, ResponseTrailers::Pending)
        {
            this.trailers =
                ResponseTrailers::Complete(this.staged_trailers.take().unwrap_or_default());
        }
        if let Poll::Ready(Some(Ok(frame))) = &frame
            && let Some(data) = frame.data_ref()
            && let Some(transfer) = &this.transfer
        {
            transfer.record_decoded(data.len());
        }
        if matches!(frame, Poll::Ready(None | Some(Err(_)))) {
            this.activity.take();
        }
        if !this.diagnostics.is_retained() {
            return frame;
        }
        match &frame {
            Poll::Ready(Some(Err(_))) => {
                this.diagnostics.finish(crate::RequestTimingOutcome::Failed)
            }
            Poll::Ready(None) => this
                .diagnostics
                .finish(crate::RequestTimingOutcome::Completed),
            Poll::Ready(Some(Ok(_))) if finish_on_last_frame && this.is_end_stream() => this
                .diagnostics
                .finish(crate::RequestTimingOutcome::Completed),
            _ => {}
        }
        frame
    }

    fn poll_frame_inner(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestError>>> {
        let this = self;
        let frame = match this.content.take() {
            None => this.poll_wire_frame(context),
            Some(ContentState::Reject(error)) => {
                this.close();
                Poll::Ready(Some(Err(error)))
            }
            Some(state @ ContentState::Decode(_)) => {
                this.content = Some(state);
                this.poll_decoded_frame(context)
            }
        };
        let frame = match frame {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(trailers) = frame.trailers_ref()
                    && let Some((authentication, protocol)) = this.proxy_authentication.as_mut()
                    && let Err(error) = authentication.trailers(trailers)
                {
                    let error = Self::proxy_authentication_error(*protocol, error);
                    this.close();
                    return Poll::Ready(Some(Err(this.error_with_origin(error))));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                if let Some((authentication, protocol)) = this.proxy_authentication.take()
                    && let Err(error) = authentication.finish()
                {
                    this.close();
                    return Poll::Ready(Some(Err(
                        this.error_with_origin(Self::proxy_authentication_error(protocol, error))
                    )));
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.close();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Pending => Poll::Pending,
        };
        frame.map(|frame| frame.map(|result| result.map_err(|error| this.error_with_origin(error))))
    }

    fn end_stream(&self) -> bool {
        if self
            .transfer
            .as_ref()
            .is_some_and(|stream| stream.buffered_len() != 0)
        {
            return false;
        }
        if self.content.is_some() || self.proxy_authentication.is_some() {
            return false;
        }
        match &self.inner {
            Some(ResponseBodyInner::Http1(body)) => body.is_end_stream(),
            Some(ResponseBodyInner::Http2(body)) => body.is_end_stream(),
            Some(ResponseBodyInner::Http3(body)) => body.is_end_stream(),
            None => true,
        }
    }

    fn body_size_hint(&self) -> SizeHint {
        if self.content.is_some() {
            return SizeHint::default();
        }
        let mut hint = match &self.inner {
            Some(ResponseBodyInner::Http1(body)) => body.size_hint(),
            Some(ResponseBodyInner::Http2(body)) => body.size_hint(),
            Some(ResponseBodyInner::Http3(body)) => body.size_hint(),
            None => SizeHint::with_exact(0),
        };
        let buffered = self
            .transfer
            .as_ref()
            .map_or(0, |stream| stream.buffered_len()) as u64;
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(buffered));
        }
        hint.set_lower(hint.lower().saturating_add(buffered));
        hint
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        if !self.diagnostics.is_retained() {
            return;
        }
        self.diagnostics.finish(if self.is_end_stream() {
            crate::RequestTimingOutcome::Completed
        } else {
            crate::RequestTimingOutcome::Abandoned
        });
    }
}

#[cfg(test)]
mod tests;
