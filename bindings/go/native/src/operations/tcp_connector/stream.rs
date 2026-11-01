use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError, Weak},
    task::{Context, Poll, Waker},
};

use phantom::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{CREDIT, Cause, Notice, Provider, error};
use crate::error::Failure;

#[derive(Default)]
struct Read {
    ticket: u64,
    credit: usize,
    bytes: Bytes,
    error: Option<Arc<Cause>>,
    eof: bool,
    waker: Option<Waker>,
}
#[derive(Default)]
struct Write {
    ticket: u64,
    pending: usize,
    error: Option<Arc<Cause>>,
    unsupported: bool,
    shutdown: bool,
    shutdown_pending: bool,
    waker: Option<Waker>,
}
#[derive(Default)]
struct State {
    closed: bool,
    admission: Option<tokio::sync::OwnedSemaphorePermit>,
    read: Read,
    write: Write,
}
pub(super) struct Connection {
    owner: Weak<Provider>,
    id: u64,
    state: Mutex<State>,
}
impl Connection {
    pub(super) fn is_closed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
    }

    pub(super) fn hold_admission(&self, permit: tokio::sync::OwnedSemaphorePermit) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admission = Some(permit);
    }

    pub(super) fn release_admission(&self) {
        let permit = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admission
            .take();
        drop(permit);
    }

    pub(super) fn new(owner: Weak<Provider>, id: u64) -> Arc<Self> {
        Arc::new(Self {
            owner,
            id,
            state: Mutex::new(State::default()),
        })
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return;
        }
        state.closed = true;
        let read = state.read.waker.take();
        let write = state.write.waker.take();
        drop(state);
        if let Some(owner) = self.owner.upgrade() {
            owner.notice(Notice {
                kind: 6,
                connection: self.id,
                ..Notice::default()
            });
        }
        if let Some(waker) = read {
            waker.wake();
        }
        if let Some(waker) = write {
            waker.wake();
        }
    }

    pub(super) fn reply(
        &self,
        owner: &Arc<Provider>,
        ticket: u64,
        kind: u64,
        outcome: u64,
        count: usize,
        bytes: Bytes,
    ) -> Result<bool, Failure> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Ok(false);
        }
        let waker = match kind {
            3 => {
                let read = &mut state.read;
                if read.credit == 0 || read.ticket != ticket {
                    return Err(Failure::new("tcp_read_closed"));
                }
                if count > read.credit
                    || count != bytes.len()
                    || outcome > 2
                    || (outcome == 0 && count == 0)
                {
                    return Err(Failure::new("invalid_tcp_reply"));
                }
                read.bytes = bytes;
                read.credit = 0;
                read.eof = outcome == 1;
                if outcome == 2 {
                    read.error = Some(owner.marker(self.id, ticket, 3)?);
                }
                read.waker.take()
            }
            4 => {
                let write = &mut state.write;
                if write.pending == 0 || write.ticket != ticket {
                    return Err(Failure::new("tcp_write_closed"));
                }
                if count > write.pending
                    || !bytes.is_empty()
                    || outcome > 1
                    || (outcome == 0 && count != write.pending)
                {
                    return Err(Failure::new("invalid_tcp_reply"));
                }
                write.pending = 0;
                if outcome == 1 {
                    write.error = Some(owner.marker(self.id, ticket, 4)?);
                }
                write.waker.take()
            }
            5 => {
                let write = &mut state.write;
                if !write.shutdown_pending || write.ticket != ticket {
                    return Err(Failure::new("tcp_shutdown_closed"));
                }
                if count != 0 || !bytes.is_empty() || outcome > 2 {
                    return Err(Failure::new("invalid_tcp_reply"));
                }
                write.shutdown_pending = false;
                write.shutdown = outcome == 0;
                if outcome != 0 {
                    write.error = Some(owner.marker(self.id, ticket, 5)?);
                    write.unsupported = outcome == 2;
                }
                write.waker.take()
            }
            _ => return Err(Failure::new("invalid_tcp_operation")),
        };
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(true)
    }
}
pub(super) struct BridgeStream(pub(super) Arc<Connection>);
impl Drop for BridgeStream {
    fn drop(&mut self) {
        self.0.close();
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "caller TCP stream closed")
}
fn write_error(write: &Write) -> Option<io::Error> {
    write.error.as_ref().map(|cause| {
        error(
            Arc::clone(cause),
            if write.unsupported {
                io::ErrorKind::Unsupported
            } else {
                io::ErrorKind::Other
            },
        )
    })
}

impl AsyncRead for BridgeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let connection = &self.0;
        let mut state = connection
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !state.read.bytes.is_empty() {
            let count = buffer.remaining().min(state.read.bytes.len());
            buffer.put_slice(&state.read.bytes.split_to(count));
            return Poll::Ready(Ok(()));
        }
        if let Some(cause) = &state.read.error {
            return Poll::Ready(Err(error(Arc::clone(cause), io::ErrorKind::Other)));
        }
        if state.read.eof {
            return Poll::Ready(Ok(()));
        }
        if state.closed {
            return Poll::Ready(Err(closed()));
        }
        state.read.waker = Some(context.waker().clone());
        if state.read.credit != 0 {
            return Poll::Pending;
        }
        let Some(owner) = connection.owner.upgrade() else {
            return Poll::Ready(Err(closed()));
        };
        let Some(ticket) = state.read.ticket.checked_add(1) else {
            return Poll::Ready(Err(io::Error::other("caller TCP read tickets exhausted")));
        };
        state.read.ticket = ticket;
        state.read.credit = buffer.remaining().min(CREDIT);
        let maximum = state.read.credit;
        drop(state);
        owner.notice(Notice {
            kind: 3,
            connection: connection.id,
            ticket,
            maximum,
            ..Notice::default()
        });
        Poll::Pending
    }
}
impl AsyncWrite for BridgeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let connection = &self.0;
        let mut state = connection
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(error) = write_error(&state.write) {
            return Poll::Ready(Err(error));
        }
        if state.closed || state.write.shutdown || state.write.shutdown_pending {
            return Poll::Ready(Err(closed()));
        }
        if state.write.pending != 0 {
            state.write.waker = Some(context.waker().clone());
            return Poll::Pending;
        }
        let Some(owner) = connection.owner.upgrade() else {
            return Poll::Ready(Err(closed()));
        };
        let Some(ticket) = state.write.ticket.checked_add(1) else {
            return Poll::Ready(Err(io::Error::other("caller TCP write tickets exhausted")));
        };
        let count = buffer.len().min(CREDIT);
        state.write.ticket = ticket;
        state.write.pending = count;
        drop(state);
        owner.notice(Notice {
            kind: 4,
            connection: connection.id,
            ticket,
            bytes: Bytes::copy_from_slice(&buffer[..count]),
            ..Notice::default()
        });
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(error) = write_error(&state.write) {
            return Poll::Ready(Err(error));
        }
        if state.closed {
            return Poll::Ready(Err(closed()));
        }
        if state.write.pending != 0 {
            state.write.waker = Some(context.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(context) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        let connection = &self.0;
        let mut state = connection
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.write.shutdown {
            return Poll::Ready(Ok(()));
        }
        state.write.waker = Some(context.waker().clone());
        if state.write.shutdown_pending {
            return Poll::Pending;
        }
        let Some(owner) = connection.owner.upgrade() else {
            return Poll::Ready(Err(closed()));
        };
        let Some(ticket) = state.write.ticket.checked_add(1) else {
            return Poll::Ready(Err(io::Error::other(
                "caller TCP shutdown tickets exhausted",
            )));
        };
        state.write.ticket = ticket;
        state.write.shutdown_pending = true;
        drop(state);
        owner.notice(Notice {
            kind: 5,
            connection: connection.id,
            ticket,
            ..Notice::default()
        });
        Poll::Pending
    }
}
