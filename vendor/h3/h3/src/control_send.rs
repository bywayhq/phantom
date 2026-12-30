//! The local control stream, shared by the connection driver and requests.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
};

use bytes::{Buf, BufMut};
use futures_util::{future, ready};

use crate::{
    proto::coding::{BufMutExt, Encode},
    quic::{SendStream, StreamErrorIncoming},
    stream::WriteBuf,
};

/// A `PRIORITY_UPDATE` frame for a request stream (RFC 9218, section 7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PriorityUpdateFrame {
    stream_id: u64,
    value: [u8; PriorityUpdateFrame::MAX_VALUE_LEN],
    len: u8,
}

impl PriorityUpdateFrame {
    /// The frame type that names a request stream.
    const TYPE: u64 = 0xf0700;
    pub(crate) const MAX_VALUE_LEN: usize = 32;
    /// A four-byte type, a one-byte length, the stream ID, and the value.
    pub(crate) const MAX_ENCODED_SIZE: usize = 4 + 1 + 8 + Self::MAX_VALUE_LEN;

    /// `value` holds at most [`Self::MAX_VALUE_LEN`] bytes; `stream_id` is a
    /// QUIC stream ID and so fits a variable-length integer.
    pub(crate) fn new(stream_id: u64, value: &[u8]) -> Option<Self> {
        if value.len() > Self::MAX_VALUE_LEN {
            return None;
        }
        let mut field = [0; Self::MAX_VALUE_LEN];
        field[..value.len()].copy_from_slice(value);
        Some(Self {
            stream_id,
            value: field,
            len: value.len() as u8,
        })
    }

    fn value(&self) -> &[u8] {
        &self.value[..usize::from(self.len)]
    }
}

impl Encode for PriorityUpdateFrame {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        let id_len = 1_usize << (varint_prefix(self.stream_id));
        buf.write_var(Self::TYPE);
        buf.write_var((id_len + self.value().len()) as u64);
        buf.write_var(self.stream_id);
        buf.put_slice(self.value());
    }
}

/// The two-bit length prefix of `value` as a QUIC variable-length integer.
const fn varint_prefix(value: u64) -> u32 {
    if value < 1 << 6 {
        0
    } else if value < 1 << 14 {
        1
    } else if value < 1 << 30 {
        2
    } else {
        3
    }
}

struct State<S> {
    stream: S,
    queued: VecDeque<PriorityUpdateFrame>,
}

/// The control stream's sending side.
///
/// The driver writes SETTINGS and GOAWAY through it. A request queues its
/// `PRIORITY_UPDATE` frame and writes it at once when the stream is ready, so
/// the frame follows the request's HEADERS without waiting for the driver to
/// run. The driver writes whatever a request could not.
pub(crate) struct ControlSend<S> {
    state: Arc<Mutex<State<S>>>,
}

impl<S> Clone for ControlSend<S> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<S> ControlSend<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                stream,
                queued: VecDeque::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<S>> {
        // Every critical section leaves the queue and stream consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the queued frames in order, then `data`.
    pub(crate) async fn write<D, B>(&self, data: D) -> Result<(), StreamErrorIncoming>
    where
        S: SendStream<B>,
        D: Into<WriteBuf<B>>,
        B: Buf,
    {
        future::poll_fn(|cx| self.poll_flush::<B>(cx)).await?;
        self.lock().stream.send_data(data)?;
        future::poll_fn(|cx| self.lock().stream.poll_ready(cx)).await
    }

    /// Queues `frame` behind earlier ones and writes as much as the stream
    /// takes now. Returns whether the queue is empty afterwards.
    pub(crate) fn send_priority_update<B>(
        &self,
        frame: PriorityUpdateFrame,
        cx: &mut Context<'_>,
    ) -> Result<bool, StreamErrorIncoming>
    where
        S: SendStream<B>,
        B: Buf,
    {
        self.lock().queued.push_back(frame);
        match self.poll_flush::<B>(cx) {
            Poll::Ready(result) => result.map(|()| true),
            Poll::Pending => Ok(false),
        }
    }

    /// Writes every queued frame.
    pub(crate) fn poll_flush<B>(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamErrorIncoming>>
    where
        S: SendStream<B>,
        B: Buf,
    {
        let mut state = self.lock();
        loop {
            ready!(state.stream.poll_ready(cx))?;
            let Some(frame) = state.queued.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            state.stream.send_data(frame)?;
        }
    }
}

impl<B> From<PriorityUpdateFrame> for WriteBuf<B>
where
    B: Buf,
{
    fn from(frame: PriorityUpdateFrame) -> Self {
        Self::encoded(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(frame: PriorityUpdateFrame) -> Vec<u8> {
        let mut buf = Vec::new();
        frame.encode(&mut buf);
        buf
    }

    #[test]
    fn frame_names_the_request_stream_before_the_field_value() {
        // Firefox 162.0.2 wrote these bytes for its first HTTP/3 navigation.
        let frame = PriorityUpdateFrame::new(0, b"u=0,i").unwrap();
        assert_eq!(
            encoded(frame),
            [0x80, 0x0f, 0x07, 0x00, 0x06, 0x00, b'u', b'=', b'0', b',', b'i']
        );
    }

    #[test]
    fn stream_id_uses_the_shortest_variable_length_integer() {
        let frame = PriorityUpdateFrame::new(64, b"u=2").unwrap();
        assert_eq!(
            encoded(frame),
            [0x80, 0x0f, 0x07, 0x00, 0x05, 0x40, 0x40, b'u', b'=', b'2']
        );
        let largest = PriorityUpdateFrame::new((1 << 62) - 1, &[b'i'; 32]).unwrap();
        assert_eq!(
            encoded(largest).len(),
            PriorityUpdateFrame::MAX_ENCODED_SIZE
        );
    }

    #[test]
    fn value_longer_than_the_limit_has_no_frame() {
        assert!(PriorityUpdateFrame::new(0, &[b'i'; 33]).is_none());
    }
}
