use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;

struct Noop;
impl Wake for Noop {
    fn wake(self: Arc<Self>) {}
}

fn owner() -> Arc<Provider> {
    Arc::new(Provider {
        state: Mutex::new(State {
            closed: false,
            aborted: false,
            published: false,
            idle_sent: false,
            next: 1,
            dials: HashMap::new(),
            connections: HashMap::new(),
            notices: VecDeque::new(),
            leases: 0,
        }),
        changed: Notify::new(),
        admission: Arc::new(Semaphore::new(1)),
        id: 1,
    })
}

#[test]
fn bytes_precede_eof_and_cancelled_read_keeps_its_suffix() -> Result<(), Failure> {
    let owner = owner();
    let connection = Connection::new(Arc::downgrade(&owner), 2);
    let mut stream = BridgeStream(connection.clone());
    let waker = Waker::from(Arc::new(Noop));
    let mut context = Context::from_waker(&waker);
    let mut storage = [0; 8];
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut context, &mut ReadBuf::new(&mut storage))
            .is_pending()
    );
    let notice = owner.poll();
    assert_eq!((notice.kind, notice.connection), (3, 2));
    assert!(connection.reply(
        &owner,
        notice.ticket,
        3,
        1,
        5,
        phantom::Bytes::from_static(b"hello")
    )?);
    let mut prefix = [0; 2];
    let mut read = ReadBuf::new(&mut prefix);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut context, &mut read),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(read.filled(), b"he");
    let mut read = ReadBuf::new(&mut storage);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut context, &mut read),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(read.filled(), b"llo");
    let mut read = ReadBuf::new(&mut storage);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut context, &mut read),
        Poll::Ready(Ok(()))
    ));
    assert!(read.filled().is_empty());
    Ok(())
}

#[test]
fn flush_waits_for_actual_host_write_and_keeps_partial_failure() -> Result<(), Failure> {
    let owner = owner();
    let connection = Connection::new(Arc::downgrade(&owner), 2);
    let mut stream = BridgeStream(connection.clone());
    let waker = Waker::from(Arc::new(Noop));
    let mut context = Context::from_waker(&waker);
    let input = vec![42; CREDIT + 1];
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut context, &input),
        Poll::Ready(Ok(CREDIT))
    ));
    assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
    let notice = owner.poll();
    assert_eq!(&notice.bytes[..], &input[..CREDIT]);
    assert_eq!(
        connection
            .reply(
                &owner,
                notice.ticket + 1,
                4,
                0,
                CREDIT,
                phantom::Bytes::new()
            )
            .err()
            .map(|e| e.kind),
        Some("tcp_write_closed")
    );
    assert!(connection.reply(&owner, notice.ticket, 4, 1, 3, phantom::Bytes::new())?);
    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_flush(&mut context) else {
        return Err(Failure::new("missing_host_failure"));
    };
    let cause = find(&error).ok_or_else(|| Failure::new("missing_host_failure"))?;
    assert_eq!(identity(&cause), (1, 2, notice.ticket, 4));
    assert_eq!(
        connection
            .reply(&owner, notice.ticket, 4, 0, CREDIT, phantom::Bytes::new())
            .err()
            .map(|e| e.kind),
        Some("tcp_write_closed")
    );
    Ok(())
}

#[test]
fn cancelled_dial_keeps_admission_until_actual_late_stream_cleanup() -> Result<(), Failure> {
    let owner = owner();
    let waker = Waker::from(Arc::new(Noop));
    let mut context = Context::from_waker(&waker);
    let mut first = Box::pin(owner.clone().dial(ConnectTarget {
        host: "first.test".into(),
        port: 80,
    }));
    assert!(first.as_mut().poll(&mut context).is_pending());
    let start = owner.poll();
    drop(first);
    assert_eq!(owner.poll().kind, 2);
    assert!(!owner.active(start.ticket));
    assert!(!owner.dial_reply(start.ticket, 1)?);
    let mut second = Box::pin(owner.clone().dial(ConnectTarget {
        host: "second.test".into(),
        port: 80,
    }));
    assert!(second.as_mut().poll(&mut context).is_pending());
    assert_eq!(owner.poll().kind, 0);
    assert!(!owner.dial_reply(start.ticket, 0)?);
    assert!(second.as_mut().poll(&mut context).is_pending());
    assert_eq!(owner.poll().host, "second.test");
    drop(second);
    Ok(())
}

#[test]
fn receiver_drop_during_handoff_keeps_registered_close_custody() -> Result<(), Failure> {
    let owner = owner();
    let permit = Arc::clone(&owner.admission)
        .try_acquire_owned()
        .map_err(|_| Failure::new("capacity"))?;
    let (reply, received) = oneshot::channel();
    owner
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .dials
        .insert(
            2,
            Dial {
                reply: Some(reply),
                _permit: permit,
            },
        );
    drop(received);
    assert!(owner.dial_reply(2, 1)?);
    assert_eq!(owner.admission.available_permits(), 0);
    assert_eq!(owner.poll().kind, 6);
    owner.closed(2)?;
    assert_eq!(owner.admission.available_permits(), 1);
    Ok(())
}

#[test]
fn premature_close_acknowledgement_cannot_release_a_live_stream() -> Result<(), Failure> {
    let owner = owner();
    let connection = Connection::new(Arc::downgrade(&owner), 2);
    owner
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .connections
        .insert(2, connection.clone());
    let stream = BridgeStream(connection);
    assert_eq!(
        owner.closed(2).err().map(|error| error.kind),
        Some("tcp_connection_open")
    );
    drop(stream);
    owner.closed(2)?;
    assert_eq!(
        owner.closed(2).err().map(|error| error.kind),
        Some("tcp_connection_closed")
    );
    Ok(())
}
