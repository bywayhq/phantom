use std::{
    net::Ipv4Addr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use http::HeaderName;
use phantom::{
    Client, HttpProtocol, RedirectDecision, RedirectPolicy, RequestHeader, SseErrorKind,
    profile::ClientProfile,
};
use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};

use crate::support::tls::{read_head, tls_settings};

use super::{TEST_TIMEOUT, TestResult};

#[tokio::test]
async fn source_redirect_policy_applies_to_each_get_and_strips_credentials() -> TestResult<()> {
    timeout(TEST_TIMEOUT, async {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let destination = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}/events", origin.local_addr()?);
        let target = format!("http://{}/stream", destination.local_addr()?);
        let inherited_calls = Arc::new(AtomicUsize::new(0));
        let inherited = Arc::clone(&inherited_calls);
        let client = Client::builder(ClientProfile::new(tls_settings()))
            .redirect_policy(RedirectPolicy::custom(NonZeroUsize::MIN, move |_| {
                inherited.fetch_add(1, Ordering::SeqCst);
                RedirectDecision::Reject
            }))
            .build()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let policy = RedirectPolicy::custom_async(NonZeroUsize::MIN, move |attempt| {
            let calls = Arc::clone(&observed);
            Box::pin(async move {
                tokio::task::yield_now().await;
                assert_eq!(attempt.hop(), 1);
                assert_eq!(attempt.from_url().path(), "/events");
                assert_eq!(attempt.to_url().path(), "/stream");
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(RedirectDecision::Follow)
            })
        }).credential_headers([HeaderName::from_static("x-secret")]);
        let peer = async move {
            let mut heads = Vec::new();
            for generation in 0..2 {
                let (mut source, _) = origin.accept().await?;
                heads.push(String::from_utf8(read_head(&mut source).await?)?);
                source.write_all(format!(
                    "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ).as_bytes()).await?;
                let (mut stream, _) = destination.accept().await?;
                heads.push(String::from_utf8(read_head(&mut stream).await?)?);
                if generation == 0 {
                    let body = "id: first\ndata: one\n\n";
                    stream.write_all(format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                    ).as_bytes()).await?;
                } else {
                    stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await?;
                }
            }
            TestResult::Ok(heads)
        };
        let caller = async {
            let mut source = client.event_source(HttpProtocol::Http1, &url)?
                .header(RequestHeader::new("X-Secret", "private"))
                .redirect_policy(policy)
                .initial_retry(Duration::ZERO).max_reconnects(1)
                .connect().await?.into_body();
            assert_eq!(source.next_event().await?.ok_or("first event missing")?.data(), "one");
            assert_eq!(source.next_event().await?, None);
            assert!(source.is_closed());
            TestResult::Ok(())
        };
        let (heads, ()) = tokio::try_join!(peer, caller)?;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(inherited_calls.load(Ordering::SeqCst), 0);
        for (index, head) in heads.iter().enumerate() {
            assert_eq!(head.contains("X-Secret: private\r\n"), index % 2 == 0);
            assert_eq!(head.contains("Last-Event-ID: first\r\n"), index >= 2);
        }
        TestResult::Ok(())
    }).await?
}

#[tokio::test]
async fn source_can_disable_inherited_redirects() -> TestResult<()> {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}/events", listener.local_addr()?);
        let client = Client::builder(ClientProfile::new(tls_settings()))
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN)).build()?;
        let peer = async {
            let (mut stream, _) = listener.accept().await?;
            read_head(&mut stream).await?;
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            TestResult::Ok(())
        };
        let caller = async {
            let failure = client.event_source(HttpProtocol::Http1, &url)?
                .redirect_policy(RedirectPolicy::none()).max_reconnects(0)
                .connect().await.err().ok_or("redirect unexpectedly opened a source")?;
            assert_eq!(failure.kind(), SseErrorKind::UnexpectedStatus);
            assert!(matches!(
                listener.poll_accept(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            ));
            TestResult::Ok(())
        };
        tokio::try_join!(peer, caller)?;
        TestResult::Ok(())
    }).await?
}
