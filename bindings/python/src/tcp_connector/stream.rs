use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, Waker, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CREDIT: usize = 64 * 1024;

pub(super) type IoFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'static>>;

// Dropping an in-flight future cancels its host operation. Closing schedules
// the host's full cleanup without waiting on its event loop.
pub(super) trait Backend: Send + 'static {
    fn read(&self, maximum: usize) -> IoFuture<Vec<u8>>;
    // Complete only after the entire prefix has been delivered through host backpressure.
    fn write(&self, data: Vec<u8>) -> IoFuture<()>;
    fn shutdown_write(&self) -> IoFuture<()>;
    fn close(&mut self);
}

struct ReadOperation {
    future: IoFuture<Vec<u8>>,
    maximum: usize,
}

enum WriteState {
    Idle,
    Writing(IoFuture<()>),
    Closing(IoFuture<()>),
    Closed,
}

pub(super) struct Stream<B: Backend> {
    backend: Option<B>,
    read: Option<ReadOperation>,
    read_buffer: Vec<u8>,
    read_offset: usize,
    read_eof: bool,
    read_waker: Option<Waker>,
    write: WriteState,
    write_waker: Option<Waker>,
    shutdown_requested: bool,
    write_failure: Option<io::Error>,
}

impl<B: Backend> Unpin for Stream<B> {}

impl<B: Backend> Stream<B> {
    pub(super) fn new(backend: B) -> Self {
        Self {
            backend: Some(backend),
            read: None,
            read_buffer: Vec::new(),
            read_offset: 0,
            read_eof: false,
            read_waker: None,
            write: WriteState::Idle,
            write_waker: None,
            shutdown_requested: false,
            write_failure: None,
        }
    }

    fn close(&mut self) {
        if let Some(mut backend) = self.backend.take() {
            self.read = None;
            self.read_buffer = Vec::new();
            self.write = WriteState::Closed;
            backend.close();
            if let Some(waker) = self.read_waker.take() {
                waker.wake();
            }
            if let Some(waker) = self.write_waker.take() {
                waker.wake();
            }
        }
    }

    fn closed_error(&mut self) -> io::Error {
        self.write_failure.take().unwrap_or_else(broken_pipe)
    }

    fn poll_write_operation(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let (future, next) = match &mut self.write {
            WriteState::Writing(future) => (future, WriteState::Idle),
            WriteState::Closing(future) => (future, WriteState::Closed),
            WriteState::Idle | WriteState::Closed => return Poll::Ready(Ok(())),
        };
        match future.as_mut().poll(context) {
            Poll::Pending => {
                self.write_waker = Some(context.waker().clone());
                Poll::Pending
            }
            Poll::Ready(result) => {
                self.write_waker = None;
                self.write = next;
                if result.is_err() {
                    self.close();
                }
                Poll::Ready(result)
            }
        }
    }
}

impl<B: Backend> Drop for Stream<B> {
    fn drop(&mut self) {
        self.close();
    }
}

impl<B: Backend> AsyncRead for Stream<B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = &mut *self;
        let Some(backend) = &this.backend else {
            return Poll::Ready(Err(this.closed_error()));
        };
        if this.read_eof {
            return Poll::Ready(Ok(()));
        }
        if this.read_buffer.is_empty() {
            let operation = this.read.get_or_insert_with(|| {
                let maximum = buffer.remaining().min(CREDIT);
                ReadOperation {
                    future: backend.read(maximum),
                    maximum,
                }
            });
            let result = match operation.future.as_mut().poll(context) {
                Poll::Pending => {
                    this.read_waker = Some(context.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(result) => result,
            };
            let maximum = operation.maximum;
            this.read = None;
            this.read_waker = None;

            match result {
                Ok(data) if data.len() <= maximum => {
                    this.read_eof = data.is_empty();
                    this.read_buffer = data;
                }
                Ok(_) => {
                    this.close();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "caller TCP read exceeded its byte limit",
                    )));
                }
                Err(error) => {
                    this.close();
                    return Poll::Ready(Err(error));
                }
            }
        }

        let remaining = &this.read_buffer[this.read_offset..];
        let count = remaining.len().min(buffer.remaining());
        buffer.put_slice(&remaining[..count]);
        this.read_offset += count;
        if this.read_offset == this.read_buffer.len() {
            this.read_buffer = Vec::new();
            this.read_offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<B: Backend> AsyncWrite for Stream<B> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.backend.is_none() {
            return Poll::Ready(Err(self.closed_error()));
        }
        if self.shutdown_requested {
            return Poll::Ready(Err(broken_pipe()));
        }
        ready!(self.poll_write_operation(context))?;
        let Some(backend) = &self.backend else {
            return Poll::Ready(Err(self.closed_error()));
        };
        let count = buffer.len().min(CREDIT);
        self.write = WriteState::Writing(backend.write(buffer[..count].to_vec()));

        // Once the adapter owns bytes, report their acceptance even if the
        // transport has already failed. The next operation observes that error.
        if let Poll::Ready(Err(error)) = self.poll_write_operation(context) {
            self.write_failure = Some(error);
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.backend.is_none() {
            return Poll::Ready(Err(self.closed_error()));
        }
        if matches!(self.write, WriteState::Writing(_)) {
            return self.poll_write_operation(context);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown_requested = true;
        if matches!(self.write, WriteState::Closing(_)) {
            return self.poll_write_operation(context);
        }
        ready!(self.as_mut().poll_flush(context))?;
        if matches!(self.write, WriteState::Closed) {
            return Poll::Ready(Ok(()));
        }

        let Some(backend) = &self.backend else {
            return Poll::Ready(Err(self.closed_error()));
        };
        self.write = WriteState::Closing(backend.shutdown_write());
        self.poll_write_operation(context)
    }
}

fn broken_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "caller TCP stream closed")
}

#[cfg(test)]
mod tests;
