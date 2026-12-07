use std::{
    error::Error,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};

use tokio::sync::{mpsc, oneshot};

use super::*;

type TestResult = Result<(), Box<dyn Error>>;
type Reply<T> = oneshot::Sender<io::Result<T>>;

enum Event {
    Read(usize, Reply<Vec<u8>>),
    Write(Vec<u8>, Reply<()>),
    Shutdown(Reply<()>),
    Close,
}

struct Peer {
    events: mpsc::UnboundedSender<Event>,
    immediate_write_failure: bool,
}

impl Backend for Peer {
    fn read(&self, maximum: usize) -> IoFuture<Vec<u8>> {
        self.submit(|reply| Event::Read(maximum, reply))
    }

    fn write(&self, data: Vec<u8>) -> IoFuture<()> {
        if self.immediate_write_failure {
            return Box::pin(async { Err(io::Error::other("write failed")) });
        }
        self.submit(|reply| Event::Write(data, reply))
    }

    fn shutdown_write(&self) -> IoFuture<()> {
        self.submit(Event::Shutdown)
    }

    fn close(&mut self) {
        let _ = self.events.send(Event::Close);
    }
}

impl Peer {
    fn submit<T: Send + 'static>(&self, event: impl FnOnce(Reply<T>) -> Event) -> IoFuture<T> {
        let (send, receive) = oneshot::channel();
        let request = event(send);
        let events = self.events.clone();
        Box::pin(async move {
            events
                .send(request)
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            receive.await.map_err(|_| io::ErrorKind::BrokenPipe)?
        })
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn transport() -> (Stream<Peer>, mpsc::UnboundedReceiver<Event>) {
    let (events, receiver) = mpsc::unbounded_channel();
    (
        Stream::new(Peer {
            events,
            immediate_write_failure: false,
        }),
        receiver,
    )
}

fn poll_value<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::Error::other("operation was pending")),
    }
}

#[test]
fn read_credit_is_bounded_and_survives_a_smaller_next_buffer() -> TestResult {
    let (mut stream, mut events) = transport();
    let mut stream = Pin::new(&mut stream);
    let mut context = Context::from_waker(Waker::noop());
    let mut empty = ReadBuf::new(&mut []);
    poll_value(stream.as_mut().poll_read(&mut context, &mut empty))?;
    assert!(events.try_recv().is_err());

    let mut storage = vec![0; CREDIT + 1];
    let mut large = ReadBuf::new(&mut storage);
    assert!(
        stream
            .as_mut()
            .poll_read(&mut context, &mut large)
            .is_pending()
    );
    let Event::Read(maximum, reply) = events.try_recv()? else {
        return Err("expected a read request".into());
    };
    assert_eq!(maximum, CREDIT);

    let wake_count = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut context = Context::from_waker(&waker);
    let mut storage = [0; 2];
    let mut small = ReadBuf::new(&mut storage);
    assert!(
        stream
            .as_mut()
            .poll_read(&mut context, &mut small)
            .is_pending()
    );
    assert!(reply.send(Ok(b"abcde".to_vec())).is_ok());
    assert_eq!(wake_count.0.load(Ordering::Relaxed), 1);

    poll_value(stream.as_mut().poll_read(&mut context, &mut small))?;
    assert_eq!(small.filled(), b"ab");
    let mut storage = [0; 3];
    let mut rest = ReadBuf::new(&mut storage);
    poll_value(stream.as_mut().poll_read(&mut context, &mut rest))?;
    assert_eq!(rest.filled(), b"cde");
    assert!(events.try_recv().is_err());

    small.clear();
    assert!(
        stream
            .as_mut()
            .poll_read(&mut context, &mut small)
            .is_pending()
    );
    let Event::Read(maximum, reply) = events.try_recv()? else {
        return Err("expected a read request for EOF".into());
    };
    assert_eq!(maximum, 2);
    assert!(reply.send(Ok(Vec::new())).is_ok());
    for _ in 0..2 {
        poll_value(stream.as_mut().poll_read(&mut context, &mut small))?;
        assert!(small.filled().is_empty());
    }
    assert!(events.try_recv().is_err());
    Ok(())
}

#[test]
fn writes_take_bounded_owned_prefixes_and_wait_for_drain() -> TestResult {
    let (mut stream, mut events) = transport();
    let mut stream = Pin::new(&mut stream);
    let mut context = Context::from_waker(Waker::noop());
    assert_eq!(
        poll_value(stream.as_mut().poll_write(&mut context, b""))?,
        0
    );
    assert!(events.try_recv().is_err());

    let mut source = vec![7; CREDIT + 1];
    assert_eq!(
        poll_value(stream.as_mut().poll_write(&mut context, &source))?,
        CREDIT
    );
    source.fill(0);
    let Event::Write(first, reply) = events.try_recv()? else {
        return Err("expected a write request".into());
    };
    assert_eq!(first, vec![7; CREDIT]);

    let wake_count = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut context = Context::from_waker(&waker);
    assert!(
        stream
            .as_mut()
            .poll_write(&mut context, b"cancelled buffer")
            .is_pending()
    );
    assert!(stream.as_mut().poll_flush(&mut context).is_pending());
    assert!(events.try_recv().is_err());

    assert!(reply.send(Ok(())).is_ok());
    assert_eq!(wake_count.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        poll_value(stream.as_mut().poll_write(&mut context, b"replacement"))?,
        11
    );
    let Event::Write(next, reply) = events.try_recv()? else {
        return Err("expected the replacement write".into());
    };
    assert_eq!(next, b"replacement");
    assert!(stream.as_mut().poll_flush(&mut context).is_pending());
    assert!(reply.send(Ok(())).is_ok());
    poll_value(stream.as_mut().poll_flush(&mut context))?;
    assert!(events.try_recv().is_err());
    Ok(())
}

#[test]
fn shutdown_waits_for_write_and_preserves_a_pending_read() -> TestResult {
    let (mut stream, mut events) = transport();
    let mut storage = [0; 4];
    let mut buffer = ReadBuf::new(&mut storage);
    let mut stream = Pin::new(&mut stream);
    let mut context = Context::from_waker(Waker::noop());

    assert!(
        stream
            .as_mut()
            .poll_read(&mut context, &mut buffer)
            .is_pending()
    );
    let Event::Read(4, read) = events.try_recv()? else {
        return Err("expected a read request".into());
    };
    assert_eq!(
        poll_value(stream.as_mut().poll_write(&mut context, b"hello"))?,
        5
    );
    let Event::Write(_, write) = events.try_recv()? else {
        return Err("expected a concurrent write request".into());
    };
    assert!(stream.as_mut().poll_shutdown(&mut context).is_pending());
    assert_eq!(
        poll_value(stream.as_mut().poll_write(&mut context, b"later"))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::BrokenPipe)
    );
    assert!(events.try_recv().is_err());

    assert!(write.send(Ok(())).is_ok());
    assert!(stream.as_mut().poll_shutdown(&mut context).is_pending());
    let Event::Shutdown(shutdown) = events.try_recv()? else {
        return Err("expected send-side shutdown after the write".into());
    };
    assert!(stream.as_mut().poll_shutdown(&mut context).is_pending());
    assert!(events.try_recv().is_err());
    assert!(shutdown.send(Ok(())).is_ok());
    poll_value(stream.as_mut().poll_shutdown(&mut context))?;
    poll_value(stream.as_mut().poll_shutdown(&mut context))?;
    poll_value(stream.as_mut().poll_flush(&mut context))?;
    assert!(events.try_recv().is_err());

    assert!(read.send(Ok(b"pong".to_vec())).is_ok());
    poll_value(stream.as_mut().poll_read(&mut context, &mut buffer))?;
    assert_eq!(buffer.filled(), b"pong");
    Ok(())
}

#[test]
fn oversized_read_closes_the_transport_and_wakes_a_pending_writer() -> TestResult {
    let (mut stream, mut events) = transport();
    let write_wakes = Arc::new(WakeCount::default());
    let write_waker = Waker::from(Arc::clone(&write_wakes));
    let mut write_context = Context::from_waker(&write_waker);
    let mut context = Context::from_waker(Waker::noop());
    let mut storage = [0; 1];
    let mut buffer = ReadBuf::new(&mut storage);
    let mut pinned = Pin::new(&mut stream);

    assert_eq!(
        poll_value(pinned.as_mut().poll_write(&mut write_context, b"x"))?,
        1
    );
    let Event::Write(_, write) = events.try_recv()? else {
        return Err("expected a write request".into());
    };
    assert!(
        pinned
            .as_mut()
            .poll_read(&mut context, &mut buffer)
            .is_pending()
    );
    let Event::Read(1, read) = events.try_recv()? else {
        return Err("expected a one-byte read request".into());
    };
    assert!(read.send(Ok(b"oversized".to_vec())).is_ok());

    assert_eq!(
        poll_value(pinned.as_mut().poll_read(&mut context, &mut buffer))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert!(buffer.filled().is_empty());
    assert!(write.is_closed());
    assert_eq!(write_wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(events.try_recv()?, Event::Close));
    assert_eq!(
        poll_value(pinned.as_mut().poll_flush(&mut write_context))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::BrokenPipe)
    );

    drop(stream);
    assert!(events.try_recv().is_err());
    Ok(())
}

#[test]
fn failed_write_preserves_the_error_after_accepting_the_prefix() -> TestResult {
    for immediate in [false, true] {
        let (mut stream, mut events) = transport();
        let Some(backend) = &mut stream.backend else {
            return Err("expected a live transport".into());
        };
        backend.immediate_write_failure = immediate;
        let mut pinned = Pin::new(&mut stream);
        let mut context = Context::from_waker(Waker::noop());
        let read_wakes = Arc::new(WakeCount::default());
        let read_waker = Waker::from(Arc::clone(&read_wakes));
        let mut read_context = Context::from_waker(&read_waker);
        let mut storage = [0; 1];
        let mut buffer = ReadBuf::new(&mut storage);

        assert!(
            pinned
                .as_mut()
                .poll_read(&mut read_context, &mut buffer)
                .is_pending()
        );
        let Event::Read(_, read) = events.try_recv()? else {
            return Err("expected a read request".into());
        };
        assert_eq!(
            poll_value(pinned.as_mut().poll_write(&mut context, b"first"))?,
            5
        );
        if !immediate {
            let Event::Write(data, reply) = events.try_recv()? else {
                return Err("expected a write request".into());
            };
            assert_eq!(data, b"first");
            assert!(reply.send(Err(io::Error::other("write failed"))).is_ok());
        }
        let error = poll_value(pinned.as_mut().poll_write(&mut context, b"next"))
            .err()
            .ok_or("the failed write should refuse the next buffer")?;
        assert_eq!(error.to_string(), "write failed");
        assert!(read.is_closed());
        assert_eq!(read_wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(events.try_recv()?, Event::Close));
        assert!(events.try_recv().is_err());
    }
    Ok(())
}

#[test]
fn dropping_the_stream_cancels_both_in_flight_operations_before_close() -> TestResult {
    let (mut stream, mut events) = transport();
    let mut pinned = Pin::new(&mut stream);
    let mut context = Context::from_waker(Waker::noop());
    let mut storage = [0; 1];
    let mut buffer = ReadBuf::new(&mut storage);
    assert!(
        pinned
            .as_mut()
            .poll_read(&mut context, &mut buffer)
            .is_pending()
    );
    let Event::Read(_, read) = events.try_recv()? else {
        return Err("expected a read request".into());
    };
    assert_eq!(
        poll_value(pinned.as_mut().poll_write(&mut context, b"x"))?,
        1
    );
    let Event::Write(_, write) = events.try_recv()? else {
        return Err("expected a write request".into());
    };
    assert!(!read.is_closed());
    assert!(!write.is_closed());

    drop(stream);

    assert!(read.is_closed());
    assert!(write.is_closed());
    assert!(matches!(events.try_recv()?, Event::Close));
    assert!(events.try_recv().is_err());
    Ok(())
}

#[test]
fn dropping_the_stream_cancels_a_pending_send_side_shutdown() -> TestResult {
    let (mut stream, mut events) = transport();
    let mut context = Context::from_waker(Waker::noop());

    assert!(
        Pin::new(&mut stream)
            .poll_shutdown(&mut context)
            .is_pending()
    );
    let Event::Shutdown(shutdown) = events.try_recv()? else {
        return Err("expected send-side shutdown".into());
    };
    assert!(!shutdown.is_closed());

    drop(stream);

    assert!(shutdown.is_closed());
    assert!(matches!(events.try_recv()?, Event::Close));
    assert!(events.try_recv().is_err());
    Ok(())
}
