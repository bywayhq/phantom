//! Client implementation of the HTTP/3 protocol

use std::{
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::{atomic::AtomicUsize, Arc},
    task::{Context, Poll, Waker},
};

use bytes::{Buf, BytesMut};
use futures_util::future;
use http::request;

#[cfg(feature = "tracing")]
use tracing::{info, instrument, trace};

use tokio::sync::watch;

use crate::{
    config::Settings,
    connection::{self, ConnectionInner},
    control_send::{ControlSend, PriorityUpdateFrame},
    error::{
        connection_error_creators::CloseStream, internal_error::InternalConnectionError, Code,
        ConnectionError, StreamError,
    },
    ext::PriorityUpdate,
    frame::FrameStream,
    proto::{
        frame::Frame,
        headers::{Header, HeaderError},
        push::PushId,
    },
    qpack,
    quic::{self, StreamId},
    shared_state::{ConnectionState, SharedState},
    stream::{self, BufRecvStream},
};

use super::{outbound_qpack, stream::RequestStream};

/// HTTP/3 request sender
///
/// [`send_request()`] initiates a new request and will resolve when it is ready to be sent
/// to the server. Then a [`RequestStream`] will be returned to send a request body (for
/// POST, PUT methods) and receive a response. After the whole body is sent, it is necessary
/// to call [`RequestStream::finish()`] to let the server know the request transfer is complete.
/// This includes the cases where no body is sent at all.
///
/// This struct is cloneable so multiple requests can be sent concurrently.
///
/// Existing instances are atomically counted internally, so whenever all of them have been
/// dropped, the connection will be automatically closed with HTTP/3 connection error code
/// `HTTP_NO_ERROR = 0`.
///
/// # Examples
///
/// ## Sending a request with no body
///
/// ```rust
/// # use h3::{quic, client::*};
/// # use http::{Request, Response};
/// # use bytes::Buf;
/// # async fn doc<T,B>(mut send_request: SendRequest<T, B>) -> Result<(), Box<dyn std::error::Error>>
/// # where
/// #     T: quic::OpenStreams<B>,
/// #     B: Buf,
/// # {
/// // Prepare the HTTP request to send to the server
/// let request = Request::get("https://www.example.com/").body(())?;
///
/// // Send the request to the server
/// let mut req_stream: RequestStream<_, _> = send_request.send_request(request).await?;
/// // Don't forget to end up the request by finishing the send stream.
/// req_stream.finish().await?;
/// // Receive the response
/// let response: Response<()> = req_stream.recv_response().await?;
/// // Process the response...
/// # Ok(())
/// # }
/// # pub fn main() {}
/// ```
///
/// ## Sending a request with a body and trailers
///
/// ```rust
/// # use h3::{quic, client::*};
/// # use http::{Request, Response, HeaderMap};
/// # use bytes::{Buf, Bytes};
/// # async fn doc<T,B>(mut send_request: SendRequest<T, Bytes>) -> Result<(), Box<dyn std::error::Error>>
/// # where
/// #     T: quic::OpenStreams<Bytes>,
/// # {
/// // Prepare the HTTP request to send to the server
/// let request = Request::get("https://www.example.com/").body(())?;
///
/// // Send the request to the server
/// let mut req_stream = send_request.send_request(request).await?;
/// // Send some data
/// req_stream.send_data("body".into()).await?;
/// // Prepare the trailers
/// let mut trailers = HeaderMap::new();
/// trailers.insert("trailer", "value".parse()?);
/// // Send them and finish the send stream
/// req_stream.send_trailers(trailers).await?;
/// // We don't need to finish the send stream, as `send_trailers()` did it for us
///
/// // Receive the response.
/// let response = req_stream.recv_response().await?;
/// // Process the response...
/// # Ok(())
/// # }
/// # pub fn main() {}
/// ```
///
/// [`send_request()`]: struct.SendRequest.html#method.send_request
/// [`RequestStream`]: struct.RequestStream.html
/// [`RequestStream::finish()`]: struct.RequestStream.html#method.finish
pub struct SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    pub(super) open: T,
    pub(super) control_send: ControlSend<T::SendStream>,
    pub(super) conn_state: Arc<SharedState>,
    pub(super) qpack_decoder: Arc<qpack::DecoderState>,
    pub(super) max_field_section_size: u64, // maximum size for a header we receive
    // counts instances of SendRequest to close the connection when the last is dropped.
    pub(super) sender_count: Arc<AtomicUsize>,
    pub(super) _buf: PhantomData<fn(B)>,
    pub(super) send_grease_frame: bool,
    pub(super) outbound_qpack: Option<outbound_qpack::Sender>,
}

impl<T, B> ConnectionState for SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        &self.conn_state
    }
}

impl<T, B> CloseStream for SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
}

/// Waits for the peer's HTTP/3 SETTINGS
///
/// Extensions negotiated by a peer setting, such as extended CONNECT, must not
/// be used before that setting has been received.
//= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
//# An HTTP implementation MUST NOT send frames or requests that would be
//# invalid based on its current understanding of the peer's settings.
#[derive(Debug)]
pub struct PeerSettings {
    conn_state: Arc<SharedState>,
    ready: watch::Receiver<bool>,
}

impl ConnectionState for PeerSettings {
    fn shared_state(&self) -> &SharedState {
        &self.conn_state
    }
}

impl CloseStream for PeerSettings {}

impl PeerSettings {
    /// Resolves with the peer's settings, or with the connection error that
    /// ended the connection before or after they arrived
    pub async fn ready(&mut self) -> Result<Settings, StreamError> {
        loop {
            if let Some(error) = self.existing_connection_error() {
                return Err(error);
            }
            if *self.ready.borrow_and_update() {
                return Ok(self.settings());
            }
            if self.ready.changed().await.is_err() {
                return Err(
                    self.handle_connection_error_on_stream(InternalConnectionError::new(
                        Code::H3_INTERNAL_ERROR,
                        "peer settings signal closed".to_string(),
                    )),
                );
            }
        }
    }
}

impl<T, B> SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    /// Returns a handle that resolves once the peer's SETTINGS are known
    ///
    /// Settings delivered through [`crate::client::Builder::peer_application_settings`]
    /// count as known before the control stream arrives. The handle owns its
    /// connection state, so it can be awaited without borrowing this sender.
    pub fn peer_settings(&self) -> PeerSettings {
        PeerSettings {
            conn_state: Arc::clone(&self.conn_state),
            ready: self.subscribe_peer_settings_ready(),
        }
    }

    /// Send an HTTP/3 request to the server
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn send_request(
        &mut self,
        req: http::Request<()>,
    ) -> Result<RequestStream<T::BidiStream, B>, StreamError> {
        if let Some(error) = self.check_peer_connection_closing() {
            return Err(error);
        };

        let (parts, _) = req.into_parts();
        let request::Parts {
            method,
            uri,
            headers,
            mut extensions,
            ..
        } = parts;
        let priority_update = extensions.remove::<PriorityUpdate>();
        let (first_update, priority_update) = match priority_update {
            Some(update) if update.is_before_headers() => (Some(update), None),
            update => (None, update),
        };
        let headers = Header::request(method, uri, headers, extensions).map_err(|error| {
            if matches!(
                error,
                HeaderError::ContradictedOrderedHeaders | HeaderError::InvalidPseudoHeaderOrder
            ) {
                StreamError::InvalidRequest(error.to_string())
            } else {
                self.handle_connection_error_on_stream(InternalConnectionError {
                    code: Code::H3_INTERNAL_ERROR,
                    message: "Failed to build request headers".to_string(),
                })
            }
        })?;

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
        //= type=TODO
        //# Characters in field names MUST be
        //# converted to lowercase prior to their encoding.

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.1
        //= type=TODO
        //# To allow for better compression efficiency, the Cookie header field
        //# ([COOKIES]) MAY be split into separate field lines, each with one or
        //# more cookie-pairs, before compression.

        let stream = if let Some(mut outbound) = self.outbound_qpack.clone() {
            let fields = headers.into_iter().collect::<Vec<_>>();
            let mem_size = fields.iter().try_fold(0_u64, |size, field| {
                u64::try_from(field.mem_size())
                    .ok()
                    .and_then(|field_size| size.checked_add(field_size))
            });
            let Some(mem_size) = mem_size else {
                return Err(StreamError::InvalidRequest(
                    "request field-section size is not representable".to_string(),
                ));
            };

            outbound
                .wait_ready()
                .await
                .map_err(|_| self.outbound_qpack_closed())?;
            if let Some(error) = self.check_peer_connection_closing() {
                return Err(error);
            }
            let peer_max_field_section_size = self.settings().max_field_section_size;
            if mem_size > peer_max_field_section_size {
                return Err(StreamError::HeaderTooBig {
                    actual_size: mem_size,
                    max_size: peer_max_field_section_size,
                });
            }

            let permit = outbound
                .reserve()
                .await
                .map_err(|_| self.outbound_qpack_closed())?;
            if let Some(error) = self.check_peer_connection_closing() {
                return Err(error);
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //= type=implication
            //# A client MUST send only a single request on a given stream.
            let mut stream = future::poll_fn(|cx| self.open.poll_open_bidi(cx))
                .await
                .map_err(|error| self.handle_quic_stream_error(error))?;
            let stream_id = quic::SendStream::send_id(&stream).into_inner();
            self.send_priority_update(stream_id, first_update)?;
            let (command, encoded) = outbound_qpack::EncodeCommand::new(stream_id, fields);
            let _ = permit.send(command);
            let mut unsent = ResetUnsentRequest::new(&mut stream);
            let written = async {
                let encoded = encoded
                    .await
                    .map_err(|_| self.outbound_qpack_closed())?
                    .map_err(|error| self.map_outbound_qpack_error(error))?;
                let outbound_qpack::Encoded { block, publication } = encoded;
                quic::SendStream::send_data(&mut *unsent, Frame::Headers(block))
                    .map_err(|error| self.handle_quic_stream_error(error))?;
                publication.published();
                future::poll_fn(|cx| quic::SendStream::poll_ready(&mut *unsent, cx))
                    .await
                    .map_err(|error| self.handle_quic_stream_error(error))
            }
            .await;
            unsent.keep();
            written?;
            self.send_priority_update(stream_id, priority_update)?;
            stream
        } else {
            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //= type=implication
            //# A client MUST send only a single request on a given stream.
            let mut stream = future::poll_fn(|cx| self.open.poll_open_bidi(cx))
                .await
                .map_err(|error| self.handle_quic_stream_error(error))?;
            let mut block = BytesMut::new();
            let mem_size = qpack::encode_stateless(&mut block, headers).map_err(|_error| {
                self.handle_connection_error_on_stream(InternalConnectionError {
                    code: Code::H3_INTERNAL_ERROR,
                    message: "Failed to encode headers".to_string(),
                })
            })?;

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
            //# An implementation that
            //# has received this parameter SHOULD NOT send an HTTP message header
            //# that exceeds the indicated size, as the peer will likely refuse to
            //# process it.
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
            //# An HTTP implementation MUST NOT send frames or requests that would be
            //# invalid based on its current understanding of the peer's settings.
            let peer_max_field_section_size = self.settings().max_field_section_size;
            if mem_size > peer_max_field_section_size {
                return Err(StreamError::HeaderTooBig {
                    actual_size: mem_size,
                    max_size: peer_max_field_section_size,
                });
            }

            let stream_id = quic::SendStream::send_id(&stream).into_inner();
            self.send_priority_update(stream_id, first_update)?;
            let mut unsent = ResetUnsentRequest::new(&mut stream);
            let written = stream::write(&mut *unsent, Frame::Headers(block.freeze())).await;
            unsent.keep();
            written.map_err(|error| self.handle_quic_stream_error(error))?;
            self.send_priority_update(stream_id, priority_update)?;
            stream
        };

        let frame_stream = FrameStream::new_request(
            BufRecvStream::new(stream),
            Arc::clone(&self.qpack_decoder),
            &self.conn_state,
        )
        .map_err(|error| {
            self.handle_connection_error_on_stream(InternalConnectionError::new(
                Code::H3_EXCESSIVE_LOAD,
                error.to_string(),
            ))
        })?;

        let request_stream = RequestStream {
            inner: connection::RequestStream::new(
                frame_stream,
                self.max_field_section_size,
                self.conn_state.clone(),
                self.send_grease_frame,
            ),
            response_headers: None,
            outbound_qpack: self.outbound_qpack.clone(),
        };
        // send the grease frame only once
        self.send_grease_frame = false;
        Ok(request_stream)
    }

    /// Writes the request's `PRIORITY_UPDATE` frame on the control stream.
    ///
    /// The caller chooses whether the frame goes before or after it hands the
    /// request's HEADERS frame to the transport. What the control stream
    /// cannot take now is left to the connection driver.
    fn send_priority_update(
        &mut self,
        stream_id: u64,
        priority_update: Option<PriorityUpdate>,
    ) -> Result<(), StreamError> {
        let Some(priority_update) = priority_update else {
            return Ok(());
        };
        let Some(frame) = PriorityUpdateFrame::new(stream_id, priority_update.as_bytes()) else {
            return Err(StreamError::InvalidRequest(
                "priority update value is too long".to_string(),
            ));
        };
        // A waker of the driver is registered below when the write is left to
        // it, so this context only lets the transport be polled.
        let mut cx = Context::from_waker(Waker::noop());
        match self.control_send.send_priority_update::<B>(frame, &mut cx) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.waker().wake();
                Ok(())
            }
            Err(error) => Err(self.handle_quic_stream_error(error)),
        }
    }

    fn outbound_qpack_closed(&mut self) -> StreamError {
        self.existing_connection_error().unwrap_or_else(|| {
            self.handle_connection_error_on_stream(InternalConnectionError::new(
                Code::H3_INTERNAL_ERROR,
                "outbound QPACK driver stopped".to_string(),
            ))
        })
    }

    fn map_outbound_qpack_error(&mut self, error: outbound_qpack::EncodeError) -> StreamError {
        let message = error.to_string();
        match error {
            outbound_qpack::EncodeError::InstructionsTooLarge { .. } => {
                StreamError::InvalidRequest(message)
            }
            outbound_qpack::EncodeError::Codec(_) => {
                self.handle_connection_error_on_stream(InternalConnectionError::new(
                    Code::H3_INTERNAL_ERROR,
                    format!("failed to encode request fields with QPACK: {message}"),
                ))
            }
        }
    }
}

/// Resets a request stream whose `send_request` future is dropped before its
/// HEADERS frame is written
///
/// Quinn finishes a send stream that is dropped, so a `send_request` future
/// dropped while its HEADERS frame waits for flow control would end the stream
/// after a truncated frame, which RFC 9114 section 7.1 makes a connection
/// error. The guard resets the stream and stops it with
/// `H3_REQUEST_CANCELLED` (RFC 9114 section 8.1) instead, which ends only
/// this stream. A write that completes, or fails, keeps the stream.
struct ResetUnsentRequest<'a, S, B>
where
    S: quic::SendStream<B> + quic::RecvStream,
    B: Buf,
{
    stream: &'a mut S,
    kept: bool,
    _buf: PhantomData<fn(B)>,
}

impl<'a, S, B> ResetUnsentRequest<'a, S, B>
where
    S: quic::SendStream<B> + quic::RecvStream,
    B: Buf,
{
    fn new(stream: &'a mut S) -> Self {
        Self {
            stream,
            kept: false,
            _buf: PhantomData,
        }
    }

    /// Keeps the stream once the HEADERS write has completed or failed
    fn keep(mut self) {
        self.kept = true;
    }
}

impl<S, B> Deref for ResetUnsentRequest<'_, S, B>
where
    S: quic::SendStream<B> + quic::RecvStream,
    B: Buf,
{
    type Target = S;

    fn deref(&self) -> &S {
        self.stream
    }
}

impl<S, B> DerefMut for ResetUnsentRequest<'_, S, B>
where
    S: quic::SendStream<B> + quic::RecvStream,
    B: Buf,
{
    fn deref_mut(&mut self) -> &mut S {
        self.stream
    }
}

impl<S, B> Drop for ResetUnsentRequest<'_, S, B>
where
    S: quic::SendStream<B> + quic::RecvStream,
    B: Buf,
{
    fn drop(&mut self) {
        if !self.kept {
            let code = Code::H3_REQUEST_CANCELLED.value();
            self.stream.reset(code);
            self.stream.stop_sending(code);
        }
    }
}

impl<T, B> Clone for SendRequest<T, B>
where
    T: quic::OpenStreams<B> + Clone,
    B: Buf,
{
    fn clone(&self) -> Self {
        self.sender_count
            .fetch_add(1, std::sync::atomic::Ordering::Release);

        Self {
            conn_state: self.conn_state.clone(),
            qpack_decoder: Arc::clone(&self.qpack_decoder),
            open: self.open.clone(),
            control_send: self.control_send.clone(),
            max_field_section_size: self.max_field_section_size,
            sender_count: self.sender_count.clone(),
            _buf: PhantomData,
            send_grease_frame: self.send_grease_frame,
            outbound_qpack: self.outbound_qpack.clone(),
        }
    }
}

impl<T, B> Drop for SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    fn drop(&mut self) {
        if self
            .sender_count
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.handle_connection_error_on_stream(InternalConnectionError::new(
                Code::H3_NO_ERROR,
                "Connection closed by client".to_string(),
            ));
        }
    }
}

/// Client connection driver
///
/// Maintains the internal state of an HTTP/3 connection, including control and QPACK.
/// It needs to be polled continuously via [`poll_close()`]. On connection closure, this
/// will resolve to `Ok(())` if the peer sent `HTTP_NO_ERROR`, or `Err()` if a connection-level
/// error occurred.
///
/// [`shutdown()`] initiates a graceful shutdown of this connection. After calling it, no request
/// initiation will be further allowed. Then [`poll_close()`] will resolve when all ongoing requests
/// and push streams complete. Finally, a connection closure with `HTTP_NO_ERROR` code will be
/// sent to the server.
///
/// # Examples
///
/// ## Drive a connection concurrently
///
/// ```rust
/// # use bytes::Buf;
/// # use futures_util::future;
/// # use h3::{client::*, quic};
/// # use tokio::task::JoinHandle;
/// # async fn doc<C, B>(mut connection: Connection<C, B>)
/// #    -> JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>
/// # where
/// #    C: quic::Connection<B> + Send + 'static,
/// #    C::SendStream: Send + 'static,
/// #    C::SendStream: quic::SendStreamUnframed<B>,
/// #    C::RecvStream: Send + 'static,
/// #    B: Buf + Send + 'static,
/// # {
/// // Run the driver on a different task
/// tokio::spawn(async move {
///     future::poll_fn(|cx| connection.poll_close(cx)).await;
///     Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
/// })
/// # }
/// ```
///
/// ## Shutdown a connection gracefully
///
/// ```rust
/// # use bytes::Buf;
/// # use futures_util::future;
/// # use h3::quic;
/// # use h3::client::Connection;
/// # use h3::client::SendRequest;
/// # use tokio::{self, sync::oneshot, task::JoinHandle};
/// # async fn doc<C, B>(mut connection: Connection<C, B>)
/// #    -> Result<(), Box<dyn std::error::Error + Send + Sync>>
/// # where
/// #    C: quic::Connection<B> + Send + 'static,
/// #    C::SendStream: Send + 'static,
/// #    C::SendStream: quic::SendStreamUnframed<B>,
/// #    C::RecvStream: Send + 'static,
/// #    B: Buf + Send + 'static,
/// # {
/// // Prepare a channel to stop the driver thread
/// let (shutdown_tx, shutdown_rx) = oneshot::channel();
///
/// // Run the driver on a different task
/// let driver = tokio::spawn(async move {
///     tokio::select! {
///         // Drive the connection
///         closed = future::poll_fn(|cx| connection.poll_close(cx)) => closed,
///         // Listen for shutdown condition
///         max_streams = shutdown_rx => {
///             // Initiate shutdown
///             connection.shutdown(max_streams?);
///             // Wait for ongoing work to complete
///             future::poll_fn(|cx| connection.poll_close(cx)).await
///         }
///     };
///
///     Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
/// });
///
/// // Do client things, wait for close condition...
///
/// // Initiate shutdown
/// shutdown_tx.send(2);
/// // Wait for the connection to be closed
/// driver.await?
/// # }
/// ```
/// [`poll_close()`]: struct.Connection.html#method.poll_close
/// [`shutdown()`]: struct.Connection.html#method.shutdown
pub struct Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// TODO: breaking encapsulation for RFC9298.
    pub inner: ConnectionInner<C, B>,
    // Has a GOAWAY frame been sent? If so, this PushId is the last we are willing to accept.
    pub(super) sent_closing: Option<PushId>,
    // Has a GOAWAY frame been received? If so, this is StreamId the last the remote will accept.
    pub(super) recv_closing: Option<StreamId>,
}

impl<C, B> ConnectionState for Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        &self.inner.shared
    }
}

impl<C, B> Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// Initiate a graceful shutdown, accepting `max_push` potentially in-flight server pushes
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn shutdown(&mut self, _max_push: usize) -> Result<(), ConnectionError> {
        // TODO: Calculate remaining pushes once server push is implemented.
        self.inner.shutdown(&mut self.sent_closing, PushId(0)).await
    }

    /// Applies peer HTTP/3 SETTINGS received through TLS application settings
    /// after this connection was built.
    ///
    /// A client that sends early data builds its connection before the
    /// handshake delivers the peer's application settings. The payload is
    /// validated as [`super::Builder::peer_application_settings`] validates
    /// it. A payload without a SETTINGS frame changes nothing. SETTINGS already
    /// received on the control stream are reconciled with the payload under the
    /// rules that apply when the control stream follows builder-supplied
    /// application settings.
    ///
    /// An invalid payload, a conflict with control-stream SETTINGS, or a second
    /// application closes the connection with `H3_SETTINGS_ERROR` and returns
    /// that error.
    pub fn apply_peer_application_settings(
        &mut self,
        payload: &[u8],
    ) -> Result<(), ConnectionError> {
        match super::builder::decode_application_settings(payload) {
            Ok(Some(settings)) => self.inner.apply_late_application_settings(settings),
            Ok(None) => Ok(()),
            Err(error) => Err(self
                .inner
                .handle_connection_error(InternalConnectionError::new(
                    Code::H3_SETTINGS_ERROR,
                    format!("invalid peer application settings: {error}"),
                ))),
        }
    }

    /// Returns the SETTINGS frame received on the peer's control stream,
    /// encoded, once it has been received and applied.
    ///
    /// A client that keeps session tickets stores this value with the tickets
    /// the connection receives, and passes it to
    /// [`super::Builder::remembered_peer_settings`] when it resumes with early
    /// data. Only settings this implementation understands are included.
    pub fn peer_settings_to_remember(&self) -> Option<Vec<u8>> {
        let settings = self.inner.peer_control_settings()?;
        let mut encoded = Vec::new();
        settings.encode(&mut encoded);
        Some(encoded)
    }

    /// Wait until the connection is closed
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn wait_idle(&mut self) -> ConnectionError
    where
        C::SendStream: quic::SendStreamUnframed<B>,
    {
        future::poll_fn(|cx| self.poll_close(cx)).await
    }

    /// Maintain the connection state until it is closed
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionError>
    where
        C::SendStream: quic::SendStreamUnframed<B>,
    {
        if let Err(error) = self.inner.poll_control_send(cx) {
            return Poll::Ready(error);
        }

        if let Poll::Ready(Err(error)) = self.inner.poll_qpack(cx) {
            return Poll::Ready(error);
        }

        while let Poll::Ready(result) = self.inner.poll_control(cx) {
            match result {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
                //= type=TODO
                //# When a 0-RTT QUIC connection is being used, the initial value of each
                //# server setting is the value used in the previous session.  Clients
                //# SHOULD store the settings the server provided in the HTTP/3
                //# connection where resumption information was provided, but they MAY
                //# opt not to store settings in certain cases (e.g., if the session
                //# ticket is received before the SETTINGS frame).

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
                //= type=TODO
                //# A client MUST comply
                //# with stored settings -- or default values if no values are stored --
                //# when attempting 0-RTT.

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
                //= type=TODO
                //# Once a server has provided new settings,
                //# clients MUST comply with those values.
                Ok(Frame::Settings(_)) => {
                    #[cfg(feature = "tracing")]
                    trace!("Got settings");
                }

                Ok(Frame::Goaway(id)) => {
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.6
                    //# The GOAWAY frame is always sent on the control stream.  In the
                    //# server-to-client direction, it carries a QUIC stream ID for a client-
                    //# initiated bidirectional stream encoded as a variable-length integer.
                    //# A client MUST treat receipt of a GOAWAY frame containing a stream ID
                    //# of any other type as a connection error of type H3_ID_ERROR.
                    if !StreamId::from(id).is_request() {
                        return Poll::Ready(self.inner.handle_connection_error(
                            InternalConnectionError::new(
                                Code::H3_ID_ERROR,
                                format!("non-request StreamId in a GoAway frame: {}", id),
                            ),
                        ));
                    }
                    if let Err(err) = self.inner.process_goaway(&mut self.recv_closing, id) {
                        return Poll::Ready(err);
                    }

                    #[cfg(feature = "tracing")]
                    info!("Server initiated graceful shutdown, last: StreamId({})", id);
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
                //# If a PUSH_PROMISE frame is received on the control stream, the client
                //# MUST respond with a connection error of type H3_FRAME_UNEXPECTED.

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.7
                //# A client MUST treat the
                //# receipt of a MAX_PUSH_ID frame as a connection error of type
                //# H3_FRAME_UNEXPECTED.
                Ok(frame) => {
                    return Poll::Ready(self.inner.handle_connection_error(
                        InternalConnectionError::new(
                            Code::H3_FRAME_UNEXPECTED,
                            format!("on client control stream: {:?}", frame),
                        ),
                    ));
                }
                Err(connection_error) => {
                    return Poll::Ready(connection_error);
                }
            }
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.1
        //# Clients MUST treat
        //# receipt of a server-initiated bidirectional stream as a connection
        //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
        //# been negotiated.
        if self.inner.poll_accept_bi(cx).is_ready() {
            return Poll::Ready(
                self.inner
                    .handle_connection_error(InternalConnectionError::new(
                        Code::H3_STREAM_CREATION_ERROR,
                        "client received a server-initiated bidirectional stream".to_string(),
                    )),
            );
        }

        Poll::Pending
    }
}
