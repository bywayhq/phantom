//! Bounded response reads and recoverable HTTP status errors.

use std::{
    error::Error,
    future::{Future, poll_fn},
    io::Write,
    net::Ipv4Addr,
    task::Poll,
    time::Duration,
};

use http::{HeaderMap, Response, StatusCode, Version};
use phantom::{
    Client, ContentDecoding, HttpProtocol, RequestError, RequestErrorKind, RequestHeader,
    ResponseBody, ResponseExt, ResponseInfo, ResponseReadErrorKind, profile::ClientProfile,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use crate::support::tls::{TestResult, read_head, tls_settings};

#[cfg(feature = "charset")]
mod charset;
mod peer_contract;
#[cfg(feature = "xml")]
mod xml;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const PRIVATE: &str = "https://example.test/private?token=sensitive";

#[derive(Clone, Debug, Eq, PartialEq)]
struct Marker(&'static str);

struct Metadata {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    info: ResponseInfo,
}

impl Metadata {
    fn record(response: &mut Response<ResponseBody>) -> TestResult<Self> {
        response.extensions_mut().insert(Marker(PRIVATE));
        Ok(Self {
            status: response.status(),
            version: response.version(),
            headers: response.headers().clone(),
            info: response
                .extensions()
                .get::<ResponseInfo>()
                .ok_or("missing response info")?
                .clone(),
        })
    }

    fn check<B>(&self, response: &Response<B>) {
        assert_eq!(response.status(), self.status);
        assert_eq!(response.version(), self.version);
        assert_eq!(response.headers(), &self.headers);
        assert_eq!(
            response.extensions().get::<ResponseInfo>(),
            Some(&self.info)
        );
        assert_eq!(
            response.extensions().get::<Marker>(),
            Some(&Marker(PRIVATE))
        );
    }
}

fn wire(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire =
        format!("HTTP/1.1 {status}\r\nX-Metadata: preserved\r\n{headers}\r\n").into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn exchange(wire: Vec<u8>, decoding: ContentDecoding) -> TestResult<Response<ResponseBody>> {
    exchange_limited(wire, decoding, phantom::DEFAULT_RESPONSE_BODY_LIMIT).await
}

async fn exchange_limited(
    wire: Vec<u8>,
    decoding: ContentDecoding,
    limit: usize,
) -> TestResult<Response<ResponseBody>> {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let peer = async move {
            let (mut stream, _) = listener.accept().await?;
            let head = read_head(&mut stream).await?;
            stream.write_all(&wire).await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(head)
        };

        let (head, response) = exchange_peer(peer, async {
            let client = Client::builder(ClientProfile::new(tls_settings())).build()?;
            let response = client
                .get(&format!("http://{address}/private?token=sensitive"))?
                .protocol(HttpProtocol::Http1)
                .header(RequestHeader::new("Accept-Encoding", "gzip"))
                .content_decoding(decoding)
                .response_body_limit(limit)
                .send()
                .await?;
            Ok(response)
        })
        .await?;

        assert!(
            !head
                .windows(b"content-type:".len())
                .any(|part| part.eq_ignore_ascii_case(b"content-type:"))
        );
        Ok(response)
    })
    .await?
}

#[tokio::test]
async fn status_error_keeps_the_unread_body_and_all_metadata() -> TestResult<()> {
    let mut response = exchange(
        wire("503 Unavailable", "Content-Length: 6\r\n", b"denied"),
        ContentDecoding::none(),
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let mut error = response
        .error_for_status()
        .err()
        .ok_or("error status accepted")?;

    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    metadata.check(error.response());
    assert!(!format!("{error:?} {error}").contains("sensitive"));
    assert!(!format!("{error:?} {error}").contains("preserved"));

    error.response_mut().extensions_mut().insert(42_u32);
    let response = error.into_response().bytes().await?;

    metadata.check(&response);
    assert_eq!(response.extensions().get::<u32>(), Some(&42));
    assert_eq!(response.body(), b"denied".as_slice());

    let response = exchange_limited(
        wire("404 Not Found", "Content-Length: 0\r\n", b""),
        ContentDecoding::none(),
        0,
    )
    .await?;
    let error = response
        .error_for_status()
        .err()
        .ok_or("4xx status accepted")?;
    assert_eq!(error.status(), StatusCode::NOT_FOUND);
    assert!(error.into_response().bytes().await?.body().is_empty());
    Ok(())
}

#[tokio::test]
async fn non_error_status_and_chunked_reads_keep_headers_and_discard_trailers() -> TestResult<()> {
    let mut response = exchange_limited(
        wire(
            "302 Found",
            "Transfer-Encoding: chunked\r\nTrailer: X-Trailer\r\n",
            b"2\r\nhe\r\n3\r\nllo\r\n0\r\nX-Trailer: discarded\r\n\r\n",
        ),
        ContentDecoding::none(),
        5,
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let response = response.error_for_status()?.text().await?;

    metadata.check(&response);
    assert_eq!(response.body(), "hello");
    assert!(!response.headers().contains_key("x-trailer"));
    Ok(())
}

#[tokio::test]
async fn decoded_data_limit_returns_metadata_and_the_original_typed_body_error() -> TestResult<()> {
    let data = vec![b'x'; 1024];
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&data)?;
    let encoded = encoder.finish()?;

    assert!(encoded.len() < 100);

    let headers = format!(
        "Content-Encoding: gzip\r\nContent-Length: {}\r\n",
        encoded.len()
    );

    let mut response = exchange_limited(
        wire("200 OK", &headers, &encoded),
        ContentDecoding::advertised(4096),
        100,
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let mut error = response
        .bytes()
        .await
        .err()
        .ok_or("decoded limit ignored")?;

    assert_eq!(error.kind(), ResponseReadErrorKind::BodyLimit);
    assert_eq!(error.body_limit(), Some(100));
    let message = error.to_string();
    assert!(message.contains("100-byte limit"), "{message}");
    assert!(message.contains("response_body_limit"), "{message}");

    let original = error.request_error().ok_or("body cause missing")?;
    assert_eq!(original.kind(), RequestErrorKind::ResponseBodyLimit);
    assert!(std::ptr::eq(
        error
            .source()
            .and_then(|cause| cause.downcast_ref::<RequestError>())
            .ok_or("direct body source missing")?,
        original
    ));

    metadata.check(error.response());
    assert!(!format!("{error:?} {error}").contains("sensitive"));

    error.response_mut().extensions_mut().insert(42_u32);
    let response = error.into_response();

    metadata.check(&response);
    assert_eq!(response.extensions().get::<u32>(), Some(&42));

    let mut response = exchange_limited(
        wire("200 OK", &headers, &encoded),
        ContentDecoding::advertised(4096),
        data.len(),
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;
    let response = response.bytes().await?;
    metadata.check(&response);
    assert_eq!(response.body(), &data);
    Ok(())
}

#[tokio::test]
async fn truncated_wire_body_keeps_metadata_and_transport_classification() -> TestResult<()> {
    let mut response = exchange(
        wire("200 OK", "Content-Length: 8\r\n", b"short"),
        ContentDecoding::none(),
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let error = response
        .text()
        .await
        .err()
        .ok_or("truncated body accepted")?;

    assert_eq!(error.kind(), ResponseReadErrorKind::Body);
    assert_eq!(
        error.request_error().ok_or("body cause missing")?.kind(),
        RequestErrorKind::Http1
    );
    metadata.check(error.response());
    Ok(())
}

#[tokio::test]
async fn invalid_utf8_keeps_metadata_and_exposes_utf8_source() -> TestResult<()> {
    let mut response = exchange(
        wire("200 OK", "Content-Length: 1\r\n", &[0xff]),
        ContentDecoding::none(),
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let error = response
        .text()
        .await
        .err()
        .ok_or("invalid UTF-8 accepted")?;

    assert_eq!(error.kind(), ResponseReadErrorKind::Utf8);
    assert!(error.request_error().is_none());
    assert!(
        error
            .source()
            .is_some_and(|cause| cause.is::<std::str::Utf8Error>())
    );
    metadata.check(error.response());
    assert!(!format!("{error:?} {error}").contains("sensitive"));
    metadata.check(&error.into_response());
    Ok(())
}

#[tokio::test]
async fn dropping_a_pending_read_closes_the_unfinished_body() -> TestResult<()> {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let peer = async move {
            let (mut stream, _) = listener.accept().await?;
            read_head(&mut stream).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
                .await?;
            let mut byte = [0];
            let closed = match stream.read(&mut byte).await {
                Ok(0) => true,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    true
                }
                _ => false,
            };
            Ok::<_, Box<dyn Error + Send + Sync>>(closed)
        };

        let client = Client::builder(ClientProfile::new(tls_settings())).build()?;
        let (closed, ()) = exchange_peer(peer, async {
            let response = client
                .get(&format!("http://{address}/"))?
                .protocol(HttpProtocol::Http1)
                .send()
                .await?;
            let mut read = Box::pin(response.bytes());
            poll_fn(|context| {
                assert!(read.as_mut().poll(context).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(read);
            Ok(())
        })
        .await?;

        assert!(closed);
        Ok(())
    })
    .await?
}

#[cfg(feature = "json")]
#[tokio::test]
async fn typed_json_keeps_metadata_without_a_content_type_header() -> TestResult<()> {
    let mut response = exchange_limited(
        wire("200 OK", "Content-Length: 5\r\n", b"[1,2]"),
        ContentDecoding::none(),
        5,
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let response = response.json::<Vec<u32>>().await?;

    metadata.check(&response);
    assert_eq!(response.body(), &[1, 2]);
    assert!(!response.headers().contains_key("content-type"));
    Ok(())
}

#[cfg(feature = "json")]
#[tokio::test]
async fn invalid_json_keeps_metadata_and_its_typed_source() -> TestResult<()> {
    let mut response = exchange(
        wire("200 OK", "Content-Length: 5\r\n", b"[1,2,"),
        ContentDecoding::none(),
    )
    .await?;
    let metadata = Metadata::record(&mut response)?;

    let error = response
        .json::<Vec<u32>>()
        .await
        .err()
        .ok_or("invalid JSON accepted")?;

    assert_eq!(error.kind(), ResponseReadErrorKind::Json);
    assert!(error.request_error().is_none());
    assert!(
        error
            .source()
            .is_some_and(|cause| cause.is::<serde_json::Error>())
    );
    metadata.check(error.response());
    assert!(!format!("{error:?} {error}").contains("sensitive"));

    let response = exchange_limited(
        wire("200 OK", "Content-Length: 5\r\n", b"[1,2,"),
        ContentDecoding::none(),
        4,
    )
    .await?;

    let error = response
        .json::<Vec<u32>>()
        .await
        .err()
        .ok_or("JSON input limit ignored")?;

    assert_eq!(error.kind(), ResponseReadErrorKind::BodyLimit);
    assert_eq!(
        error.request_error().ok_or("body cause missing")?.kind(),
        RequestErrorKind::ResponseBodyLimit
    );
    Ok(())
}

#[tokio::test]
async fn a_request_limit_replaces_the_client_limit() -> TestResult<()> {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let peer = async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await?;
                read_head(&mut stream).await?;
                stream
                    .write_all(&wire(
                        "200 OK",
                        "Connection: close\r\nContent-Length: 5\r\n",
                        b"hello",
                    ))
                    .await?;
            }
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        };
        let client = Client::builder(ClientProfile::new(tls_settings()))
            .response_body_limit(4)
            .build()?;
        let url = format!("http://{address}/");
        exchange_peer(peer, async {
            let get = || {
                client
                    .get(&url)
                    .map(|request| request.protocol(HttpProtocol::Http1))
            };
            let error = get()?.send().await?.bytes().await.err();
            assert_eq!(error.and_then(|error| error.body_limit()), Some(4));
            let raised = get()?.response_body_limit(5).send().await?;
            assert_eq!(raised.bytes().await?.body(), b"hello".as_slice());
            let lowered = get()?.response_body_limit(0).send().await?;
            let error = lowered.text().await.err();
            assert_eq!(error.and_then(|error| error.body_limit()), Some(0));
            Ok(())
        })
        .await?;
        Ok(())
    })
    .await?
}

async fn exchange_peer<T, R>(
    peer: impl Future<Output = TestResult<T>>,
    request: impl Future<Output = TestResult<R>>,
) -> TestResult<(T, R)> {
    tokio::try_join!(peer, request)
}
