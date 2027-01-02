//! HTTP/2 session admission and connection-lifecycle integration tests.

use std::{
    error::Error,
    future::{Future, poll_fn},
    net::Ipv4Addr,
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
    time::Duration,
};

use btls::ssl::{Ssl, SslAcceptor};
use bytes::Bytes;
use http::{Method, Response};
use http_body_util::BodyExt;
use phantom::{HttpProtocol, RequestErrorKind};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};
use tokio_btls::SslStream;

use crate::support::{deadline::FixtureDeadline, h2 as h2_support, tls as tls_support};

use super::peer_completion::{self, Peer};
use h2_support::{accept_client_preface, read_request_headers, write_frame};
use tls_support::{H2_ALPN, TestIdentity, client_builder, test_client};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[tokio::test]
async fn http2_admission_is_bounded_until_body_drop_and_cancel_safe() -> TestResult<()> {
    let mut server = None;
    let mut client_failure = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(Peer::spawn(async move {
            let stream = accept_tls(&listener, &acceptor).await?;
            let mut connection = ::http2::server::handshake(stream).await?;

            let (first_request, mut first) = connection
                .accept()
                .await
                .ok_or("connection closed before held request")??;
            let mut first_body =
                first.send_response(Response::builder().status(200).body(())?, false)?;
            first_body.send_data(Bytes::from_static(b"held"), false)?;

            let (later_request, mut later) = connection
                .accept()
                .await
                .ok_or("connection closed before admitted request")??;
            later.send_response(Response::builder().status(204).body(())?, true)?;
            drop(first_body);
            drop(first);
            drop(later);
            poll_fn(|context| connection.poll_closed(context)).await?;
            Ok::<_, Box<dyn Error + Send + Sync>>([
                first_request.uri().path().to_owned(),
                later_request.uri().path().to_owned(),
            ])
        }));

        let one = NonZeroUsize::MIN;
        let session = client_builder(&identity, true)
            .max_concurrent_http2_requests_per_origin(one)
            .max_pending_http2_requests_per_origin(one)
            .build()?;
        let held = session
            .get(&format!("https://{address}/held"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await?
            .into_body();

        let mut cancelled = Box::pin(
            session
                .get(&format!("https://{address}/cancelled"))?
                .protocol(HttpProtocol::Http2)
                .send(),
        );
        assert_pending(
            cancelled.as_mut(),
            "cancelled waiter unexpectedly completed",
        )
        .await?;
        drop(cancelled);

        let mut admitted = Box::pin(
            session
                .get(&format!("https://{address}/admitted"))?
                .protocol(HttpProtocol::Http2)
                .send(),
        );
        assert_pending(admitted.as_mut(), "admitted waiter unexpectedly completed").await?;

        let result = session
            .get(&format!("https://{address}/excess"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await;
        let error = match result {
            Ok(_) => return Err("excess request was admitted".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), RequestErrorKind::Capacity);
        client_failure = Some(error);

        drop(held);
        let response = admitted.await?;
        assert_eq!(response.status(), 204);
        response.into_body().collect().await?;
        drop(session);

        assert_eq!(
            peer_completion::join(&mut server).await?,
            ["/held", "/admitted"]
        );
        Ok(())
    })
    .await;
    let result = peer_completion::finish(caller, &mut server).await;
    peer_completion::finish_negative(result, client_failure)
}

#[tokio::test]
async fn peer_http2_stream_limit_remains_authoritative() -> TestResult<()> {
    let mut server = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(Peer::spawn(async move {
            let stream = accept_tls(&listener, &acceptor).await?;
            let mut builder = ::http2::server::Builder::new();
            builder.max_concurrent_streams(1);
            let mut connection = builder.handshake::<_, Bytes>(stream).await?;

            let (_, mut first) = connection
                .accept()
                .await
                .ok_or("connection closed before first request")??;
            let first_body =
                first.send_response(Response::builder().status(200).body(())?, false)?;
            let (_, mut second) = connection
                .accept()
                .await
                .ok_or("connection closed before peer admitted second request")??;
            second.send_response(Response::builder().status(204).body(())?, true)?;
            drop(first_body);
            drop(first);
            drop(second);
            poll_fn(|context| connection.poll_closed(context)).await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        }));

        let two = NonZeroUsize::new(2).ok_or("two must be non-zero")?;
        let session = client_builder(&identity, true)
            .max_concurrent_http2_requests_per_origin(two)
            .build()?;
        let first = session
            .get(&format!("https://{address}/first"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await?
            .into_body();
        let second = session
            .get(&format!("https://{address}/second"))?
            .protocol(HttpProtocol::Http2)
            .send();
        tokio::pin!(second);
        assert_pending(
            second.as_mut(),
            "peer stream limit did not hold the second request",
        )
        .await?;

        drop(first);
        let response = second.await?;
        assert_eq!(response.status(), 204);
        response.into_body().collect().await?;
        drop(session);
        peer_completion::join(&mut server).await?;
        Ok(())
    })
    .await;
    peer_completion::finish(caller, &mut server).await
}

#[tokio::test]
async fn goaway_replaces_connection_while_eligible_body_finishes() -> TestResult<()> {
    let mut server = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(Peer::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            accept_client_preface(&mut first).await?;
            read_request_headers(&mut first, 1).await?;

            write_frame(&mut first, 0x1, 0x4, 1, &[0x88]).await?;
            write_frame(&mut first, 0x7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]).await?;
            write_frame(&mut first, 0x0, 0, 1, b"before").await?;
            first.flush().await?;

            let replacement = accept_tls(&listener, &acceptor).await?;
            write_frame(&mut first, 0x0, 0x1, 1, b"after").await?;
            first.flush().await?;

            let requests = serve_requests(replacement, 1).await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(requests)
        }));

        let session = test_client(&identity, true)?;
        let response = session
            .get(&format!("https://{address}/held"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await?;
        let mut held = response.into_body();
        assert_eq!(next_data(&mut held).await?, "before");

        let later = session
            .get(&format!("https://{address}/later"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await?;
        assert_eq!(later.status(), 204);
        later.into_body().collect().await?;
        assert_eq!(held.collect().await?.to_bytes(), "after");
        drop(session);

        assert_eq!(
            peer_completion::join(&mut server).await?,
            vec![(1, "/later".to_owned())]
        );
        Ok(())
    })
    .await;
    peer_completion::finish(caller, &mut server).await
}

#[tokio::test]
async fn graceful_goaway_retries_a_bodyless_get_once_on_a_replacement() -> TestResult<()> {
    let mut server = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(Peer::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            accept_client_preface(&mut first).await?;
            read_request_headers(&mut first, 1).await?;
            write_frame(&mut first, 0x7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]).await?;
            first.flush().await?;
            first.shutdown().await?;

            let replacement = accept_tls(&listener, &acceptor).await?;
            serve_requests(replacement, 1).await
        }));

        let session = test_client(&identity, true)?;
        let response = session
            .get(&format!("https://{address}/failed"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await?;
        assert_eq!(response.status(), 204);
        response.into_body().collect().await?;
        drop(session);

        assert_eq!(
            peer_completion::join(&mut server).await?,
            vec![(1, "/failed".to_owned())]
        );
        Ok(())
    })
    .await;
    peer_completion::finish(caller, &mut server).await
}

#[tokio::test]
async fn goaway_processed_boundary_preserves_lower_stream_and_retries_higher_stream()
-> TestResult<()> {
    let mut server = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(Peer::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            accept_client_preface(&mut first).await?;
            read_request_headers(&mut first, 1).await?;
            read_request_headers(&mut first, 3).await?;

            write_frame(&mut first, 0x1, 0x5, 1, &[0x89]).await?;
            write_frame(&mut first, 0x7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]).await?;
            first.flush().await?;
            first.shutdown().await?;

            let replacement = accept_tls(&listener, &acceptor).await?;
            serve_requests(replacement, 1).await
        }));

        let two = NonZeroUsize::new(2).ok_or("two must be non-zero")?;
        let session = client_builder(&identity, true)
            .max_concurrent_http2_requests_per_origin(two)
            .build()?;
        let lower = session
            .get(&format!("https://{address}/lower"))?
            .protocol(HttpProtocol::Http2)
            .send();
        let higher = session
            .get(&format!("https://{address}/higher"))?
            .protocol(HttpProtocol::Http2)
            .send();
        let (lower, higher) = tokio::join!(lower, higher);

        let lower = lower?;
        assert_eq!(lower.status(), 204);
        lower.into_body().collect().await?;
        let higher = higher?;
        assert_eq!(higher.status(), 204);
        higher.into_body().collect().await?;
        drop(session);

        assert_eq!(
            peer_completion::join(&mut server).await?,
            vec![(1, "/higher".to_owned())]
        );
        Ok(())
    })
    .await;
    peer_completion::finish(caller, &mut server).await
}

#[tokio::test]
async fn graceful_goaway_retry_is_bounded_to_one_replacement() -> TestResult<()> {
    let mut server = None;
    let mut client_failure = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        let (client_done_tx, client_done_rx) = oneshot::channel();
        server = Some(Peer::spawn(async move {
            for _ in 0..2 {
                let mut stream = accept_tls(&listener, &acceptor).await?;
                accept_client_preface(&mut stream).await?;
                read_request_headers(&mut stream, 1).await?;
                write_frame(&mut stream, 0x7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]).await?;
                stream.flush().await?;
                stream.shutdown().await?;
            }

            tokio::select! {
                biased;
                accepted = listener.accept() => {
                    accepted?;
                    Ok::<_, Box<dyn Error + Send + Sync>>(false)
                }
                completed = client_done_rx => {
                    completed?;
                    Ok(true)
                }
            }
        }));

        let session = test_client(&identity, true)?;
        let result = session
            .get(&format!("https://{address}/bounded"))?
            .protocol(HttpProtocol::Http2)
            .send()
            .await;
        let error = match result {
            Ok(_) => return Err("request survived a second graceful GOAWAY".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), RequestErrorKind::Http2);
        client_failure = Some(error);
        client_done_tx
            .send(())
            .map_err(|_| "server stopped before client completion")?;
        assert!(
            peer_completion::join(&mut server).await?,
            "a second retry opened a third connection"
        );
        Ok(())
    })
    .await;
    let result = peer_completion::finish(caller, &mut server).await;
    peer_completion::finish_negative(result, client_failure)
}

#[tokio::test]
async fn graceful_goaway_does_not_replay_a_request_body() -> TestResult<()> {
    assert_goaway_not_retried(
        Method::GET,
        Some(Bytes::from_static(b"owned body")),
        "/body",
        0,
    )
    .await
}

#[tokio::test]
async fn graceful_goaway_does_not_replay_another_method() -> TestResult<()> {
    assert_goaway_not_retried(Method::POST, None, "/post", 0).await
}

#[tokio::test]
async fn error_goaway_does_not_replay_a_bodyless_get() -> TestResult<()> {
    assert_goaway_not_retried(Method::GET, None, "/protocol-error", 1).await
}

async fn assert_goaway_not_retried(
    method: Method,
    body: Option<Bytes>,
    path: &'static str,
    reason_code: u32,
) -> TestResult<()> {
    let mut server = None;
    let mut client_failure = None;
    let caller = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        let (client_done_tx, client_done_rx) = oneshot::channel();
        server = Some(Peer::spawn(async move {
            let mut stream = accept_tls(&listener, &acceptor).await?;
            accept_client_preface(&mut stream).await?;
            read_request_headers(&mut stream, 1).await?;
            let mut goaway = [0_u8; 8];
            goaway[4..].copy_from_slice(&reason_code.to_be_bytes());
            write_frame(&mut stream, 0x7, 0, 0, &goaway).await?;
            stream.flush().await?;
            stream.shutdown().await?;

            tokio::select! {
                biased;
                accepted = listener.accept() => {
                    accepted?;
                    Ok::<_, Box<dyn Error + Send + Sync>>(false)
                }
                completed = client_done_rx => {
                    completed?;
                    Ok(true)
                }
            }
        }));

        let session = test_client(&identity, true)?;
        let mut request = session
            .request(method, &format!("https://{address}{path}"))?
            .protocol(HttpProtocol::Http2);
        if let Some(body) = body {
            request = request.body(body);
        }
        let result = request.send().await;
        let error = match result {
            Ok(_) => return Err("ineligible request was replayed after GOAWAY".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), RequestErrorKind::Http2);
        client_failure = Some(error);
        client_done_tx
            .send(())
            .map_err(|_| "server stopped before client completion")?;
        assert!(
            peer_completion::join(&mut server).await?,
            "ineligible replay opened a replacement connection"
        );
        Ok(())
    })
    .await;
    let result = peer_completion::finish(caller, &mut server).await;
    peer_completion::finish_negative(result, client_failure)
}

async fn assert_pending<F>(mut future: Pin<&mut F>, message: &'static str) -> TestResult<()>
where
    F: Future,
{
    poll_fn(|context| match future.as_mut().poll(context) {
        Poll::Pending => Poll::Ready(Ok(())),
        Poll::Ready(_) => Poll::Ready(Err(message.into())),
    })
    .await
}

async fn next_data(body: &mut phantom::ResponseBody) -> TestResult<Bytes> {
    loop {
        let frame = body.frame().await.ok_or("response body ended")??;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            return Ok(data);
        }
    }
}

async fn serve_requests(
    stream: SslStream<TcpStream>,
    count: usize,
) -> TestResult<Vec<(u32, String)>> {
    let mut connection = ::http2::server::handshake(stream).await?;
    let mut requests = Vec::with_capacity(count);
    for _ in 0..count {
        let (request, mut respond) = connection
            .accept()
            .await
            .ok_or("connection closed before expected request")??;
        requests.push((
            respond.stream_id().as_u32(),
            request.uri().path().to_owned(),
        ));
        respond.send_response(Response::builder().status(204).body(())?, true)?;
    }
    poll_fn(|context| connection.poll_closed(context)).await?;
    Ok(requests)
}

async fn accept_tls(
    listener: &TcpListener,
    acceptor: &SslAcceptor,
) -> TestResult<SslStream<TcpStream>> {
    let (tcp, _) = listener.accept().await?;
    let ssl = Ssl::new(acceptor.context())?;
    let mut stream = SslStream::new(ssl, tcp)?;
    Pin::new(&mut stream).accept().await?;
    Ok(stream)
}

pub(super) async fn bounded<F>(future: F) -> TestResult<()>
where
    F: Future<Output = TestResult<()>>,
{
    timeout(TEST_TIMEOUT, future)
        .await
        .map_err(|elapsed| FixtureDeadline::new("session test exceeded its deadline", elapsed))?
}
