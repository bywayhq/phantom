use crate::codec::UserError;
use crate::codec::UserError::*;
use crate::ext::HpackEncoderProfile;
use crate::frame::{self, Frame, FrameSize};
use crate::{hpack, tracing};

use bytes::{Buf, BufMut, BytesMut};
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_write_buf;

use std::io::{self, Cursor};

// A macro to get around a method needing to borrow &mut self
macro_rules! limited_write_buf {
    ($self:expr) => {{
        let limit = $self.max_frame_size() + frame::HEADER_LEN;
        $self.buf.get_mut().limit(limit)
    }};
}

#[derive(Debug)]
pub struct FramedWrite<T, B> {
    /// Upstream `AsyncWrite`
    inner: T,
    final_flush_done: bool,

    encoder: Encoder<B>,
}

#[derive(Debug)]
struct Encoder<B> {
    /// HPACK encoder
    hpack: hpack::Encoder,

    /// Write buffer
    ///
    /// TODO: Should this be a ring buffer?
    buf: Cursor<BytesMut>,

    /// Next frame to encode
    next: Option<Next<B>>,

    /// Last data frame
    last_data_frame: Option<frame::Data<B>>,

    /// Max frame size, this is specified by the peer
    max_frame_size: FrameSize,

    /// Chain payloads bigger than this.
    chain_threshold: usize,

    /// Min buffer required to attempt to write a frame
    min_buffer_capacity: usize,

    /// Set when every frame goes out in a write of its own.
    frame_writes: Option<FrameWrites>,
}

/// Where each write ends while frames go out in separate writes.
///
/// The opening is the exception: the client preface, the initial SETTINGS
/// frame and the WINDOW_UPDATE frames before the first other frame share one
/// write.
#[derive(Debug)]
struct FrameWrites {
    /// Buffer offsets at which a write ends, in order.
    ends: VecDeque<usize>,

    /// Whether only the opening has been buffered so far.
    opening: bool,

    /// Whether a stream's WINDOW_UPDATE shares the write of the HEADERS
    /// frame it follows.
    join_stream_window_update: bool,

    /// The stream whose complete header block is the last frame buffered,
    /// while its write can still take that stream's WINDOW_UPDATE.
    joinable: Option<frame::StreamId>,

    /// Whether consecutive DATA frames share writes of [`DATA_WRITE_LEN`]
    /// bytes instead of each being a write.
    continuous_data: bool,

    /// Whether the last frame buffered is a DATA frame, whose write the
    /// next DATA frame continues.
    data_run: bool,
}

/// The length of a write while DATA frames leave as one run of bytes: the
/// most plaintext one TLS record holds (RFC 8446 section 5.1).
const DATA_WRITE_LEN: usize = 16_384;

#[derive(Debug)]
enum Next<B> {
    Data(frame::Data<B>),
    Continuation(frame::Continuation),
}

/// Initialize the connection with this amount of write buffer.
///
/// The minimum MAX_FRAME_SIZE is 16kb, so always be able to send a HEADERS
/// frame that big.
const DEFAULT_BUFFER_CAPACITY: usize = 16 * 1_024;

/// Chain payloads bigger than this when vectored I/O is enabled. The remote
/// will never advertise a max frame size less than this (well, the spec says
/// the max frame size can't be less than 16kb, so not even close).
const CHAIN_THRESHOLD: usize = 256;

/// Chain payloads bigger than this when vectored I/O is **not** enabled.
/// A larger value in this scenario will reduce the number of small and
/// fragmented data being sent, and hereby improve the throughput.
const CHAIN_THRESHOLD_WITHOUT_VECTORED_IO: usize = 1024;

// TODO: Make generic
impl<T, B> FramedWrite<T, B>
where
    T: AsyncWrite + Unpin,
    B: Buf,
{
    pub fn new(inner: T) -> FramedWrite<T, B> {
        let chain_threshold = if inner.is_write_vectored() {
            CHAIN_THRESHOLD
        } else {
            CHAIN_THRESHOLD_WITHOUT_VECTORED_IO
        };
        FramedWrite {
            inner,
            final_flush_done: false,
            encoder: Encoder {
                hpack: hpack::Encoder::default(),
                buf: Cursor::new(BytesMut::with_capacity(DEFAULT_BUFFER_CAPACITY)),
                next: None,
                last_data_frame: None,
                max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
                chain_threshold,
                min_buffer_capacity: chain_threshold + frame::HEADER_LEN,
                frame_writes: None,
            },
        }
    }

    /// Returns `Ready` when `send` is able to accept a frame
    ///
    /// Calling this function may result in the current contents of the buffer
    /// to be flushed to `T`.
    pub fn poll_ready(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.encoder.has_capacity() {
            // Try flushing. This makes room for a frame that is ready, so a
            // run of DATA frames keeps the bytes that do not fill a write.
            ready!(self.flush_buffered(cx, false))?;

            if !self.encoder.has_capacity() {
                return Poll::Pending;
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Buffer a frame.
    ///
    /// `poll_ready` must be called first to ensure that a frame may be
    /// accepted.
    pub fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        self.encoder.buffer(item)
    }

    /// Flush buffered data to the wire
    pub fn flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        self.flush_buffered(cx, true)
    }

    /// Writes buffered frames. Unless `all` is set, the end of a run of DATA
    /// frames that does not fill a write stays buffered for the next frame.
    fn flush_buffered(&mut self, cx: &mut Context, all: bool) -> Poll<io::Result<()>> {
        let _span = tracing::trace_span!("FramedWrite::flush");

        'frames: loop {
            while !self.encoder.is_empty() {
                if !all && self.encoder.data_run_is_short() {
                    self.encoder.keep_unwritten();
                    break 'frames;
                }
                let n = match self.encoder.next {
                    Some(Next::Data(ref mut frame)) => {
                        tracing::trace!(queued_data_frame = true);
                        let mut buf = (&mut self.encoder.buf).chain(frame.payload_mut());
                        ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                    }
                    _ if self.encoder.frame_writes.is_some() => {
                        tracing::trace!(queued_data_frame = false);
                        let limit = self.encoder.next_write_len();
                        let mut buf = (&mut self.encoder.buf).take(limit);
                        ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                    }
                    _ => {
                        tracing::trace!(queued_data_frame = false);
                        ready!(poll_write_buf(
                            Pin::new(&mut self.inner),
                            cx,
                            &mut self.encoder.buf
                        ))?
                    }
                };
                if n == 0 {
                    // No progress is possible; retrying would busy-loop.
                    tracing::trace!("write returned zero, but non-zero bytes remaining");
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }

            match self.encoder.unset_frame() {
                ControlFlow::Continue => (),
                ControlFlow::Break => break,
            }
        }

        tracing::trace!("flushing buffer");
        // Flush the upstream
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;

        Poll::Ready(Ok(()))
    }

    /// Close the codec
    pub fn shutdown(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.final_flush_done {
            ready!(self.flush(cx))?;
            self.final_flush_done = true;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[must_use]
enum ControlFlow {
    Continue,
    Break,
}

impl<B> Encoder<B>
where
    B: Buf,
{
    fn unset_frame(&mut self) -> ControlFlow {
        // Clear internal buffer
        self.buf.set_position(0);
        self.buf.get_mut().clear();
        if let Some(writes) = &mut self.frame_writes {
            writes.ends.clear();
            writes.joinable = None;
            writes.data_run = false;
        }

        // The data frame has been written, so unset it
        match self.next.take() {
            Some(Next::Data(frame)) => {
                self.last_data_frame = Some(frame);
                debug_assert!(self.is_empty());
                ControlFlow::Break
            }
            Some(Next::Continuation(frame)) => {
                // Buffer the continuation frame, then try to write again
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = frame.encode(&mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
                ControlFlow::Continue
            }
            None => ControlFlow::Break,
        }
    }

    fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        // Ensure that we have enough capacity to accept the write.
        assert!(self.has_capacity());
        let _span = tracing::trace_span!("FramedWrite::buffer", frame = ?item);

        tracing::debug!(frame = ?item, "send");

        if let Some(writes) = &mut self.frame_writes {
            let opens = match item {
                Frame::Settings(ref settings) => !settings.is_ack(),
                Frame::WindowUpdate(_) => true,
                _ => false,
            };
            if writes.opening && !opens {
                writes.opening = false;
                writes.ends.push_back(self.buf.get_ref().len());
            }
            // A WINDOW_UPDATE for the stream whose HEADERS frame ends the
            // buffer extends that frame's write instead of starting one.
            let joins = match item {
                Frame::WindowUpdate(ref update) => writes.joinable == Some(update.stream_id()),
                _ => false,
            };
            // A DATA frame that follows a DATA frame continues its write.
            let data = writes.continuous_data && matches!(item, Frame::Data(_));
            let continues = data && writes.data_run;
            if (joins || continues) && writes.ends.back() == Some(&self.buf.get_ref().len()) {
                writes.ends.pop_back();
            }
            writes.data_run = data;
            writes.joinable = match item {
                Frame::Headers(ref headers) if writes.join_stream_window_update => {
                    Some(headers.stream_id())
                }
                _ => None,
            };
        }

        match item {
            Frame::Data(mut v) => {
                // Ensure that the payload is not greater than the max frame.
                let len = v.payload().remaining();

                if len > self.max_frame_size() {
                    return Err(PayloadTooBig);
                }

                if len >= self.chain_threshold {
                    let head = v.head();

                    // Encode the frame head to the buffer
                    head.encode(len, self.buf.get_mut());

                    if self.buf.get_ref().remaining() < self.chain_threshold {
                        let extra_bytes = self.chain_threshold - self.buf.remaining();
                        self.buf.get_mut().put(v.payload_mut().take(extra_bytes));
                    }

                    // Save the data frame
                    self.next = Some(Next::Data(v));
                } else {
                    v.encode_chunk(self.buf.get_mut());

                    // The chunk has been fully encoded, so there is no need to
                    // keep it around
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");

                    // Save off the last frame...
                    self.last_data_frame = Some(v);
                }
            }
            Frame::Headers(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::PushPromise(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::Settings(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded settings");
            }
            Frame::GoAway(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded go_away");
            }
            Frame::Ping(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded ping");
            }
            Frame::WindowUpdate(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded window_update");
            }

            Frame::Priority(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded priority; rem={:?}", self.buf.remaining());
            }
            Frame::Reset(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded reset");
            }
            Frame::AltSvc(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded altsvc");
            }
        }

        if let Some(writes) = &mut self.frame_writes {
            if !writes.opening {
                writes.ends.push_back(self.buf.get_ref().len());
            }
            // CONTINUATION frames are encoded after this write.
            if self.next.is_some() {
                writes.joinable = None;
            }
        }

        Ok(())
    }

    /// How much of the buffer the next write takes.
    fn next_write_len(&mut self) -> usize {
        let written = self.buf.position() as usize;
        let buffered = self.buf.get_ref().len();
        let end = self.frame_writes.as_mut().and_then(|writes| {
            while writes.ends.front().is_some_and(|end| *end <= written) {
                writes.ends.pop_front();
            }
            writes.ends.front().copied()
        });
        let len = end.unwrap_or(buffered) - written;
        match &self.frame_writes {
            Some(writes) if writes.continuous_data => len.min(DATA_WRITE_LEN),
            _ => len,
        }
    }

    /// Whether everything left to write belongs to a run of DATA frames that
    /// ends the buffer and is shorter than one write, and the buffer has
    /// room for another frame once only those bytes are in it.
    fn data_run_is_short(&self) -> bool {
        let Some(writes) = &self.frame_writes else {
            return false;
        };
        if !writes.data_run || self.next.is_some() {
            return false;
        }
        let written = self.buf.position() as usize;
        let left = self.buf.get_ref().len() - written;
        // The run ends the buffer, so it starts where the write before it
        // ends.
        let start = writes.ends.iter().rev().nth(1).copied().unwrap_or(0);
        written >= start
            && left < DATA_WRITE_LEN
            && self.buf.get_ref().capacity() - left >= self.max_frame_size() + frame::HEADER_LEN
    }

    /// Moves the unwritten end of a run of DATA frames to the front of the
    /// buffer, where the next DATA frame continues it.
    fn keep_unwritten(&mut self) {
        let written = self.buf.position() as usize;
        let bytes = self.buf.get_mut();
        let kept = bytes.len() - written;
        bytes.copy_within(written.., 0);
        bytes.truncate(kept);
        self.buf.set_position(0);
        if let Some(writes) = &mut self.frame_writes {
            writes.ends.clear();
            writes.ends.push_back(kept);
        }
    }

    fn has_capacity(&self) -> bool {
        if self.frame_writes.is_some() {
            // A whole frame is copied into the buffer. Take one when the
            // buffer is empty, and more while they fit without growing it.
            let frame = self.max_frame_size() + frame::HEADER_LEN;
            let joinable = self
                .frame_writes
                .as_ref()
                .is_some_and(|writes| writes.joinable.is_some());
            // A WINDOW_UPDATE may still join the HEADERS frame that ends the
            // buffer, so that frame is not flushed to make room.
            return self.next.is_none()
                && (joinable
                    || self.buf.get_ref().is_empty()
                    || self.buf.get_ref().capacity() - self.buf.get_ref().len() >= frame);
        }
        self.next.is_none()
            && (self.buf.get_ref().capacity() - self.buf.get_ref().len()
                >= self.min_buffer_capacity)
    }

    fn is_empty(&self) -> bool {
        match self.next {
            Some(Next::Data(ref frame)) => !frame.payload().has_remaining(),
            _ => !self.buf.has_remaining(),
        }
    }
}

impl<B> Encoder<B> {
    fn max_frame_size(&self) -> usize {
        self.max_frame_size as usize
    }
}

impl<T, B> FramedWrite<T, B> {
    /// Buffers the client preface and writes every later frame by itself.
    ///
    /// The preface, the initial SETTINGS frame and the WINDOW_UPDATE frames
    /// before the first other frame go out in one write. Each later frame is
    /// one write, head and payload together. This must be called before any
    /// frame is buffered.
    pub fn frame_writes(&mut self, preface: &[u8]) {
        let encoder = &mut self.encoder;
        debug_assert!(encoder.buf.get_ref().is_empty());
        // Hold a few whole frames, so payloads are never chained.
        encoder
            .buf
            .get_mut()
            .reserve(4 * (frame::DEFAULT_MAX_FRAME_SIZE as usize + frame::HEADER_LEN));
        encoder.buf.get_mut().put_slice(preface);
        encoder.chain_threshold = usize::MAX;
        encoder.frame_writes = Some(FrameWrites {
            ends: VecDeque::new(),
            opening: true,
            join_stream_window_update: false,
            joinable: None,
            continuous_data: false,
            data_run: false,
        });
    }

    /// Writes a stream's WINDOW_UPDATE with the HEADERS frame it follows.
    ///
    /// This must follow `frame_writes`.
    pub fn join_stream_window_update(&mut self) {
        debug_assert!(self.encoder.frame_writes.is_some());
        if let Some(writes) = &mut self.encoder.frame_writes {
            writes.join_stream_window_update = true;
        }
    }

    /// Writes consecutive DATA frames as one run of bytes, in writes of
    /// [`DATA_WRITE_LEN`] bytes that end inside a frame.
    ///
    /// This must follow `frame_writes`.
    pub fn continuous_data_writes(&mut self) {
        debug_assert!(self.encoder.frame_writes.is_some());
        if let Some(writes) = &mut self.encoder.frame_writes {
            writes.continuous_data = true;
        }
    }

    /// Returns the max frame size that can be sent
    pub fn max_frame_size(&self) -> usize {
        self.encoder.max_frame_size()
    }

    /// Set the peer's max frame size.
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(val <= frame::MAX_MAX_FRAME_SIZE as usize);
        self.encoder.max_frame_size = val as FrameSize;
    }

    /// Set the peer's header table size.
    pub fn set_header_table_size(&mut self, val: usize) {
        self.encoder.hpack.update_max_size(val);
    }

    pub fn set_hpack_encoder_profile(&mut self, profile: HpackEncoderProfile) {
        self.encoder.hpack.set_profile(profile);
    }

    /// Retrieve the last data frame that has been sent
    pub fn take_last_data_frame(&mut self) -> Option<frame::Data<B>> {
        self.encoder.last_data_frame.take()
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    #[cfg(test)]
    pub(crate) fn fill_write_capacity_for_test(&mut self) {
        let capacity = self.encoder.buf.get_ref().capacity();
        self.encoder.buf.get_mut().resize(capacity, 0);
    }
}

impl<T: AsyncRead + Unpin, B> AsyncRead for FramedWrite<T, B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

// We never project the Pin to `B`.
impl<T: Unpin, B> Unpin for FramedWrite<T, B> {}

#[cfg(feature = "unstable")]
mod unstable {
    use super::*;

    impl<T, B> FramedWrite<T, B> {
        pub fn get_ref(&self) -> &T {
            &self.inner
        }
    }
}
