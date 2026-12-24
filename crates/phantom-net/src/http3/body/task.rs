use std::{
    any::Any,
    future::{Future, pending, poll_fn},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError, Weak},
    task::Poll,
};

use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use http::HeaderMap;
use http_body::Frame;
use tokio::{
    runtime::Handle,
    sync::{Notify, mpsc, watch},
    task::{JoinError, JoinHandle},
};
use tracing::{Dispatch, Instrument, Span, debug_span, dispatcher, instrument::WithSubscriber};

use super::super::{
    DatagramMonitor, DriverSignal, Http3Connection, Http3Error, Http3ErrorKind, RequestRecvStream,
    SHUTDOWN_GRACE,
    upload::{RequestSend, UploadError},
};
use super::ResponseFraming;
use crate::shutdown_timer;

const BODY_EVENT_CAPACITY: usize = 1;

pub(super) enum BodyEvent {
    Frame(Frame<Bytes>),
    Trailers(HeaderMap, Option<crate::OrderedResponseHeaders>),
    End,
    Error(Http3Error),
    TaskError(JoinError),
}

type CleanupGuards = Mutex<Vec<Box<dyn Any + Send>>>;

pub(super) struct BodyTask {
    demand: Arc<Notify>,
    events: mpsc::Receiver<BodyEvent>,
    _cancel: watch::Sender<()>,
    cleanup_guards: Weak<CleanupGuards>,
    worker: Option<JoinHandle<()>>,
    pending: bool,
}

impl BodyTask {
    pub(super) fn spawn(
        send: RequestSend,
        recv: RequestRecvStream,
        connection: Http3Connection,
        datagrams: Option<DatagramMonitor>,
        framing: ResponseFraming,
        dispatch: Dispatch,
        span: Span,
    ) -> Self {
        let runtime = connection.runtime().clone();
        let demand = Arc::new(Notify::new());
        let demands = Arc::clone(&demand);
        let (events, receiver) = mpsc::channel(BODY_EVENT_CAPACITY);
        let (cancel, cancellation) = watch::channel(());
        let retained = Arc::new(CleanupGuards::default());
        let cleanup_guards = Arc::downgrade(&retained);

        let task = async move {
            let _retained = retained;
            run(
                send,
                recv,
                connection,
                datagrams,
                framing,
                BodyChannels {
                    demands,
                    events,
                    cancellation,
                },
            )
            .await;
        }
        .instrument(span)
        .with_subscriber(dispatch);

        // Channels request cancellation; dropping the handle leaves QUIC cleanup running.
        let worker = runtime.spawn(task);

        Self {
            demand,
            events: receiver,
            _cancel: cancel,
            cleanup_guards,
            worker: Some(worker),
            pending: false,
        }
    }

    pub(super) fn retain_until_cleanup<T>(&self, value: T)
    where
        T: Send + 'static,
    {
        // Only the worker owns the guards. A late registration after cleanup
        // must release its admission permit immediately.
        if let Some(guards) = self.cleanup_guards.upgrade() {
            guards
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Box::new(value));
        }
    }

    pub(super) fn poll_event(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> Poll<Option<BodyEvent>> {
        // A single reader can have only one outstanding demand. Notify keeps
        // its permit if the worker has not yet started waiting for it.
        if !self.pending {
            self.pending = true;
            self.demand.notify_one();
        }
        match self.events.poll_recv(context) {
            Poll::Ready(Some(event)) => {
                self.pending = false;
                Poll::Ready(Some(event))
            }
            Poll::Ready(None) => self.poll_worker(context),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_worker(&mut self, context: &mut std::task::Context<'_>) -> Poll<Option<BodyEvent>> {
        let Some(worker) = self.worker.as_mut() else {
            return Poll::Ready(None);
        };

        let result = match Pin::new(worker).poll(context) {
            Poll::Ready(result) => result,
            Poll::Pending => return Poll::Pending,
        };
        drop(self.worker.take());

        Poll::Ready(result.err().map(BodyEvent::TaskError))
    }
}

pub(super) fn defer_abort(
    mut send: RequestSend,
    mut recv: RequestRecvStream,
    connection: Http3Connection,
    code: Code,
) {
    let runtime = connection.runtime().clone();
    let dispatch = dispatcher::get_default(Clone::clone);
    let span = debug_span!("http3.stream_abort", ?code);
    let task = async move {
        reset(&mut send, &mut recv, code);
        wait_for_abort_grace().await;
        finish(send, recv, &connection, DriverSignal::ProtocolError);
    }
    .instrument(span)
    .with_subscriber(dispatch);
    drop(runtime.spawn(task));
}

#[derive(Clone, Copy)]
enum ReceiveState {
    Data,
    Trailers,
}

struct BodyChannels {
    demands: Arc<Notify>,
    events: mpsc::Sender<BodyEvent>,
    cancellation: watch::Receiver<()>,
}

async fn run(
    mut send: RequestSend,
    mut recv: RequestRecvStream,
    connection: Http3Connection,
    mut datagrams: Option<DatagramMonitor>,
    mut framing: ResponseFraming,
    channels: BodyChannels,
) {
    let BodyChannels {
        demands,
        events,
        mut cancellation,
    } = channels;
    let mut state = ReceiveState::Data;

    loop {
        tokio::select! {
            biased;
            () = wait_for_datagram(&mut datagrams) => {
                abort_for_datagram(&mut send, &mut recv, &events);
                wait_for_abort_grace().await;
                finish(send, recv, &connection, DriverSignal::ProtocolError);
                return;
            }
            _ = cancellation.changed() => {
                cancel(&mut send, &mut recv);
                wait_for_abort_grace().await;
                finish(send, recv, &connection, DriverSignal::Cancelled);
                return;
            }
            uploaded = send.uploaded() => {
                if let Some(error) = upload_failure(uploaded) {
                    fail_upload(send, recv, &connection, &events, error).await;
                    return;
                }
                continue;
            }
            () = demands.notified() => {}
        }

        loop {
            let interrupted = match state {
                ReceiveState::Data => {
                    match recv_data(&mut recv, &mut send, &mut datagrams, &mut cancellation).await {
                        Receive::Value(Ok(Some(data))) => {
                            if let Err(error) = framing.data(data.len()) {
                                fail_framing(send, recv, &connection, &events, error).await;
                                return;
                            }
                            if events
                                .send(BodyEvent::Frame(Frame::data(data)))
                                .await
                                .is_err()
                            {
                                cancel(&mut send, &mut recv);
                                wait_for_abort_grace().await;
                                finish(send, recv, &connection, DriverSignal::Cancelled);
                                return;
                            }
                            break;
                        }
                        Receive::Value(Ok(None)) => {
                            state = ReceiveState::Trailers;
                            continue;
                        }
                        Receive::Value(Err(error)) => Interrupted::Stream(error),
                        Receive::Interrupted(interrupted) => interrupted,
                    }
                }
                ReceiveState::Trailers => {
                    match recv_trailers(&mut recv, &mut send, &mut datagrams, &mut cancellation)
                        .await
                    {
                        // A complete response ends the exchange; dropping `send`
                        // resets any unfinished upload (RFC 9114 section 4.1).
                        Receive::Value(Ok(Some(trailers))) => {
                            if let Err(error) = framing.finish() {
                                fail_framing(send, recv, &connection, &events, error).await;
                                return;
                            }
                            let ordered = recv.take_ordered_trailers().map(|fields| {
                                crate::OrderedResponseHeaders::from_normalized_fields(
                                    fields.as_slice(),
                                )
                            });
                            let _ = events.send(BodyEvent::Trailers(trailers, ordered)).await;
                            finish(send, recv, &connection, DriverSignal::Complete);
                            return;
                        }
                        Receive::Value(Ok(None)) => {
                            if let Err(error) = framing.finish() {
                                fail_framing(send, recv, &connection, &events, error).await;
                                return;
                            }
                            let _ = events.send(BodyEvent::End).await;
                            finish(send, recv, &connection, DriverSignal::Complete);
                            return;
                        }
                        Receive::Value(Err(error)) => Interrupted::Stream(error),
                        Receive::Interrupted(interrupted) => interrupted,
                    }
                }
            };
            match interrupted {
                Interrupted::Stream(error) => {
                    send_error(&events, Http3Error::stream(error)).await;
                    finish(send, recv, &connection, DriverSignal::ProtocolError);
                    return;
                }
                Interrupted::Datagram => {
                    abort_for_datagram(&mut send, &mut recv, &events);
                    wait_for_abort_grace().await;
                    finish(send, recv, &connection, DriverSignal::ProtocolError);
                    return;
                }
                Interrupted::Cancelled => {
                    cancel(&mut send, &mut recv);
                    wait_for_abort_grace().await;
                    finish(send, recv, &connection, DriverSignal::Cancelled);
                    return;
                }
                Interrupted::Upload(uploaded) => {
                    if let Some(error) = upload_failure(uploaded) {
                        fail_upload(send, recv, &connection, &events, error).await;
                        return;
                    }
                }
            }
        }
    }
}

/// Classifies an upload that ended while the response was being received.
///
/// A peer STOP_SENDING ends only the upload: RFC 9114 section 4.1 lets a
/// server abort reading the request and still send a complete response.
fn upload_failure(uploaded: Result<(), UploadError>) -> Option<Http3Error> {
    match uploaded {
        Ok(()) | Err(UploadError::Stream(StreamError::RemoteTerminate { .. })) => None,
        Err(UploadError::Body(error)) => Some(error),
        Err(UploadError::Stream(error)) => Some(Http3Error::stream(error)),
    }
}

async fn fail_upload(
    mut send: RequestSend,
    mut recv: RequestRecvStream,
    connection: &Http3Connection,
    events: &mpsc::Sender<BodyEvent>,
    error: Http3Error,
) {
    cancel(&mut send, &mut recv);
    send_error(events, error).await;
    wait_for_abort_grace().await;
    finish(send, recv, connection, DriverSignal::Cancelled);
}

async fn fail_framing(
    mut send: RequestSend,
    mut recv: RequestRecvStream,
    connection: &Http3Connection,
    events: &mpsc::Sender<BodyEvent>,
    error: Http3Error,
) {
    reset(&mut send, &mut recv, Code::H3_MESSAGE_ERROR);
    send_error(events, error).await;
    wait_for_abort_grace().await;
    finish(send, recv, connection, DriverSignal::ProtocolError);
}

enum Receive<T> {
    Value(Result<T, StreamError>),
    Interrupted(Interrupted),
}

enum Interrupted {
    Stream(StreamError),
    Datagram,
    Cancelled,
    Upload(Result<(), UploadError>),
}

async fn recv_data(
    stream: &mut RequestRecvStream,
    send: &mut RequestSend,
    datagrams: &mut Option<DatagramMonitor>,
    cancellation: &mut watch::Receiver<()>,
) -> Receive<Option<Bytes>> {
    tokio::select! {
        biased;
        () = wait_for_datagram(datagrams) => Receive::Interrupted(Interrupted::Datagram),
        _ = cancellation.changed() => Receive::Interrupted(Interrupted::Cancelled),
        uploaded = send.uploaded() => Receive::Interrupted(Interrupted::Upload(uploaded)),
        result = stream.recv_data() => Receive::Value(result.map(|data| {
            data.map(|mut data| data.copy_to_bytes(data.remaining()))
        })),
    }
}

async fn recv_trailers(
    stream: &mut RequestRecvStream,
    send: &mut RequestSend,
    datagrams: &mut Option<DatagramMonitor>,
    cancellation: &mut watch::Receiver<()>,
) -> Receive<Option<HeaderMap>> {
    tokio::select! {
        biased;
        () = wait_for_datagram(datagrams) => Receive::Interrupted(Interrupted::Datagram),
        _ = cancellation.changed() => Receive::Interrupted(Interrupted::Cancelled),
        uploaded = send.uploaded() => Receive::Interrupted(Interrupted::Upload(uploaded)),
        result = stream.recv_trailers() => Receive::Value(result),
    }
}

async fn wait_for_datagram(datagrams: &mut Option<DatagramMonitor>) {
    loop {
        let Some(monitor) = datagrams.as_mut() else {
            pending::<()>().await;
            return;
        };
        if poll_fn(|context| monitor.poll_violation(context))
            .await
            .is_some()
        {
            return;
        }
        *datagrams = None;
    }
}

fn abort_for_datagram(
    send: &mut RequestSend,
    recv: &mut RequestRecvStream,
    events: &mpsc::Sender<BodyEvent>,
) {
    reset(send, recv, Code::H3_DATAGRAM_ERROR);
    let event = BodyEvent::Error(Http3Error::without_source(
        Http3ErrorKind::Protocol,
        "peer sent an HTTP Datagram for a request without datagram semantics",
    ));
    match events.try_send(event) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
        Err(mpsc::error::TrySendError::Full(event)) => {
            let events = events.clone();
            drop(Handle::current().spawn(async move {
                let _ = events.send(event).await;
            }));
        }
    }
}

fn cancel(send: &mut RequestSend, recv: &mut RequestRecvStream) {
    reset(send, recv, Code::H3_REQUEST_CANCELLED);
}

fn reset(send: &mut RequestSend, recv: &mut RequestRecvStream, code: Code) {
    recv.stop_sending(code);
    send.reset(code);
}

async fn wait_for_abort_grace() {
    match shutdown_timer::after(SHUTDOWN_GRACE) {
        Ok(deadline) => {
            let _ = deadline.await;
        }
        Err(_) => tokio::task::yield_now().await,
    }
}

fn finish(
    send: RequestSend,
    recv: RequestRecvStream,
    connection: &Http3Connection,
    signal: DriverSignal,
) {
    drop((send, recv));
    connection.record(signal);
}

async fn send_error(events: &mpsc::Sender<BodyEvent>, error: Http3Error) {
    let _ = events.send(BodyEvent::Error(error)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Wake, Waker};

    struct RespondOnDemand(mpsc::Sender<BodyEvent>);

    impl Wake for RespondOnDemand {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            assert!(
                self.0
                    .try_send(BodyEvent::Frame(Frame::data(Bytes::from_static(b"body"))))
                    .is_ok()
            );
        }
    }

    #[test]
    fn stream_cleanup_releases_current_and_late_guards() {
        let retained = Arc::new(CleanupGuards::default());
        let task = BodyTask {
            demand: Arc::new(Notify::new()),
            events: mpsc::channel(1).1,
            _cancel: watch::channel(()).0,
            cleanup_guards: Arc::downgrade(&retained),
            worker: None,
            pending: false,
        };
        let permit = Arc::new(());
        task.retain_until_cleanup(Arc::clone(&permit));
        task.retain_until_cleanup(Arc::clone(&permit));
        assert_eq!(Arc::strong_count(&permit), 3);
        drop(retained);
        assert_eq!(Arc::strong_count(&permit), 1);
        task.retain_until_cleanup(Arc::clone(&permit));
        assert_eq!(Arc::strong_count(&permit), 1);
    }

    #[test]
    fn frame_arriving_during_demand_submission_allows_the_next_demand() {
        let demand = Arc::new(Notify::new());
        let demands = Arc::clone(&demand);
        let (events, receiver) = mpsc::channel(BODY_EVENT_CAPACITY);
        let (cancel, _) = watch::channel(());
        let retained = Arc::new(CleanupGuards::default());
        let mut task = BodyTask {
            demand,
            events: receiver,
            _cancel: cancel,
            cleanup_guards: Arc::downgrade(&retained),
            worker: None,
            pending: false,
        };
        // The worker supplies a frame synchronously during notify_one.
        let mut first = std::pin::pin!(demands.notified());
        let responder = Waker::from(Arc::new(RespondOnDemand(events)));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&responder))
                .is_pending()
        );
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            task.poll_event(&mut context),
            Poll::Ready(Some(BodyEvent::Frame(_)))
        ));
        assert!(first.as_mut().poll(&mut context).is_ready());
        assert!(task.poll_event(&mut context).is_pending());
        assert!(
            std::pin::pin!(demands.notified())
                .poll(&mut context)
                .is_ready(),
            "the next body poll must request another frame"
        );
        assert!(task.poll_event(&mut context).is_pending());
        assert!(
            std::pin::pin!(demands.notified())
                .poll(&mut context)
                .is_pending(),
            "polling again before a response must not request more data"
        );
    }
}
