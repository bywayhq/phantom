//! Public response content decoding behavior.

use crate::support::h3 as h3_support;
use crate::support::tls as tls_support;

use std::{
    error::Error, future::Future, io::Write, net::Ipv4Addr, num::NonZeroUsize, time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::BodyExt;
use phantom::{
    Client, ContentCoding, ContentDecoding, HttpProtocol, HttpProxy, RedirectPolicy,
    RequestErrorKind, RequestHeader, RequestTimeoutOverrides, ResponseBody, ResponseExt,
    ResponseInfo, ResponseReadErrorKind, Route, TimeoutOverride,
    profile::{ClientProfile, RequestField, browser::firefox},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};

use tls_support::{
    H1_ALPN, H2_ALPN, TestIdentity, TestResult, accept_tls, accept_tls_stream, read_head,
    tls_settings,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const NO_CONNECTION_WINDOW: Duration = Duration::from_millis(100);
const DECODED_LIMIT: u64 = 1 << 20;
const PAYLOAD: &[u8] = b"decoded response payload, repeated to compress. ";

fn payload() -> Vec<u8> {
    PAYLOAD.repeat(64)
}

fn gzip(data: &[u8]) -> TestResult<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn deflate(data: &[u8]) -> TestResult<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn forwarding_coding_profile(forwarded: &str) -> ClientProfile {
    let mut template = firefox::v157_windows_navigation_template();
    let field = RequestField::ByForwarding {
        name: "accept-encoding".into(),
        unforwarded: Some("gzip".into()),
        forwarded: Some(forwarded.into()),
    };
    template.http1_fields = vec![field.clone()];
    template.http2_fields = vec![field];
    template.http3_fields = None;
    ClientProfile::new(tls_settings()).with_request_template(template)
}

fn forwarding_coding_client(route: Route, forwarded: &str) -> TestResult<Client> {
    Ok(Client::builder(forwarding_coding_profile(forwarded))
        .route(route)
        .build()?)
}

#[tokio::test]
async fn forwarded_template_coding_decodes_the_coding_sent_to_the_proxy() -> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let data = payload();
        let encoded = deflate(&data)?;
        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(stream, vec![http1_response("deflate", &encoded)]).await
        });
        let route = Route::http_proxy(HttpProxy::new(&format!("http://{address}"))?);
        let response = forwarding_coding_client(route, "deflate")?
            .get("http://origin.test/coded")?
            .protocol(HttpProtocol::Http1)
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        let heads = server.await??;
        assert!(heads[0].starts_with(b"GET http://origin.test/coded HTTP/1.1\r\n"));
        assert!(String::from_utf8(heads[0].clone())?.contains("accept-encoding: deflate\r\n"));
        assert_eq!(
            response_info(&response)?.decoded_content_codings(),
            [ContentCoding::Deflate]
        );
        assert_eq!(
            response.into_body().collect_with_limit(usize::MAX).await?,
            data
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn direct_template_coding_decodes_gzip_and_ignores_inactive_forwarding_value()
-> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let data = payload();
        let encoded = gzip(&data)?;
        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(stream, vec![http1_response("gzip", &encoded)]).await
        });
        let response = forwarding_coding_client(Route::direct(), "gzip;q=2")?
            .get(&format!("http://{address}/coded"))?
            .protocol(HttpProtocol::Http1)
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        let heads = server.await??;
        assert!(heads[0].starts_with(b"GET /coded HTTP/1.1\r\n"));
        assert!(String::from_utf8(heads[0].clone())?.contains("accept-encoding: gzip\r\n"));
        assert_eq!(
            response_info(&response)?.decoded_content_codings(),
            [ContentCoding::Gzip]
        );
        assert_eq!(
            response.into_body().collect_with_limit(usize::MAX).await?,
            data
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn invalid_active_forwarded_coding_fails_before_opening_the_proxy_connection()
-> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let route = Route::http_proxy(HttpProxy::new(&format!("http://{address}"))?);
        let client = forwarding_coding_client(route, "gzip;q=2")?;
        let sending = client
            .get("http://origin.test/coded")?
            .protocol(HttpProtocol::Http1)
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send();
        let error = tokio::select! {
            result = sending => result.err().ok_or("invalid active coding was accepted")?,
            accepted = listener.accept() => {
                accepted?;
                return Err("invalid active coding opened a proxy connection".into());
            }
        };
        assert_eq!(error.kind(), RequestErrorKind::InvalidHeader);
        assert!(
            timeout(NO_CONNECTION_WINDOW, listener.accept())
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn caller_coding_overrides_an_invalid_forwarded_template_value() -> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let data = payload();
        let encoded = gzip(&data)?;
        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(stream, vec![http1_response("gzip", &encoded)]).await
        });
        let route = Route::http_proxy(HttpProxy::new(&format!("http://{address}"))?);
        let response = forwarding_coding_client(route, "gzip;q=2")?
            .get("http://origin.test/coded")?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("Accept-Encoding", "gzip"))
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        let heads = server.await??;
        assert!(String::from_utf8(heads[0].clone())?.contains("accept-encoding: gzip\r\n"));
        assert_eq!(
            response.into_body().collect_with_limit(usize::MAX).await?,
            data
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn redirect_activating_invalid_forwarded_coding_fails_before_the_next_hop() -> TestResult<()>
{
    bounded(async {
        let identity = TestIdentity::generate_for_dns("origin.test")?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H1_ALPN)?;
        let server = tokio::spawn(async move {
            let mut stream = accept_plaintext(&listener).await?;
            let connect = read_head(&mut stream).await?;
            assert!(connect.starts_with(b"CONNECT origin.test:443 HTTP/1.1\r\n"));
            stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
            stream.flush().await?;
            let mut stream = accept_tls_stream(stream, acceptor).await?;
            let initial = read_head(&mut stream).await?;
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://origin.test/coded\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
            stream.flush().await?;
            drop(stream);
            let next_hop = match timeout(NO_CONNECTION_WINDOW, listener.accept()).await {
                Ok(accepted) => {
                    let (mut stream, _) = accepted?;
                    read_head(&mut stream).await?;
                    stream.write_all(&http1_response("identity", b"unexpected")).await?;
                    true
                }
                Err(_) => false,
            };
            Ok::<_, Box<dyn Error + Send + Sync>>((initial, next_hop))
        });
        let route = Route::http_proxy(HttpProxy::new(&format!("http://{address}"))?);
        let client = Client::builder(forwarding_coding_profile("gzip;q=2"))
            .add_root_certificate_der(identity.root_der)
            .route(route)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN).allow_https_downgrade())
            .build()?;
        let result = client
            .get("https://origin.test/start")?.protocol(HttpProtocol::Http1)
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await;
        let (initial, next_hop) = server.await??;
        assert!(String::from_utf8(initial)?.contains("accept-encoding: gzip\r\n"));
        let error = result.err().ok_or("invalid redirect coding was sent")?;
        assert_eq!(error.kind(), RequestErrorKind::InvalidHeader);
        assert!(!next_hop, "the invalid redirected request opened a connection");
        Ok(())
    })
    .await
}

fn brotli(data: &[u8]) -> TestResult<Vec<u8>> {
    let mut output = Vec::new();
    brotli::BrotliCompress(
        &mut std::io::Cursor::new(data),
        &mut output,
        &brotli::enc::BrotliEncoderParams::default(),
    )?;
    Ok(output)
}

fn zstd(data: &[u8]) -> TestResult<Vec<u8>> {
    Ok(zstd::encode_all(data, 3)?)
}

fn http1_response(content_encoding: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {content_encoding}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn plaintext_client() -> TestResult<Client> {
    Ok(Client::builder(ClientProfile::new(tls_settings())).build()?)
}

/// Serves `responses` in order on one accepted connection and returns each request head.
async fn serve_http1<S>(mut stream: S, responses: Vec<Vec<u8>>) -> TestResult<Vec<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut heads = Vec::new();
    for response in responses {
        heads.push(read_head(&mut stream).await?);
        stream.write_all(&response).await?;
        stream.flush().await?;
    }
    Ok(heads)
}

async fn accept_plaintext(listener: &TcpListener) -> TestResult<TcpStream> {
    Ok(listener.accept().await?.0)
}

fn response_info(response: &Response<ResponseBody>) -> TestResult<&ResponseInfo> {
    response
        .extensions()
        .get::<ResponseInfo>()
        .ok_or_else(|| "response omitted facade metadata".into())
}

async fn body_error_kind(response: Response<ResponseBody>) -> TestResult<RequestErrorKind> {
    match response.into_body().collect_with_limit(usize::MAX).await {
        Ok(_) => Err("coded body unexpectedly decoded".into()),
        Err(error) => Ok(error.kind()),
    }
}

async fn plaintext_exchange(
    response: Vec<u8>,
    accept_encoding: &str,
    policy: ContentDecoding,
) -> TestResult<(Vec<u8>, Response<ResponseBody>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let stream = accept_plaintext(&listener).await?;
        let mut heads = serve_http1(stream, vec![response]).await?;
        heads
            .pop()
            .ok_or_else(|| Box::<dyn Error + Send + Sync>::from("server observed no request"))
    });
    let response = plaintext_client()?
        .get(&format!("http://{address}/coded"))?
        .protocol(HttpProtocol::Http1)
        .header(RequestHeader::new("Accept-Encoding", accept_encoding))
        .content_decoding(policy)
        .send()
        .await?;
    let head = server.await??;
    Ok((head, response))
}

#[tokio::test]
async fn disabled_decoding_returns_wire_bytes() -> TestResult<()> {
    bounded(async {
        let encoded = gzip(&payload())?;
        let (_, response) = plaintext_exchange(
            http1_response("gzip", &encoded),
            "gzip",
            ContentDecoding::none(),
        )
        .await?;
        assert!(
            response_info(&response)?
                .decoded_content_codings()
                .is_empty()
        );
        let body = response.into_body().collect_with_limit(usize::MAX).await?;
        assert_eq!(body, encoded);
        Ok(())
    })
    .await
}

async fn default_exchange(
    client: Client,
    response: Vec<u8>,
) -> TestResult<(Vec<u8>, Response<ResponseBody>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let stream = accept_plaintext(&listener).await?;
        let mut heads = serve_http1(stream, vec![response]).await?;
        heads
            .pop()
            .ok_or_else(|| Box::<dyn Error + Send + Sync>::from("server observed no request"))
    });
    let response = client
        .get(&format!("http://{address}/coded"))?
        .protocol(HttpProtocol::Http1)
        .header(RequestHeader::new("Accept-Encoding", "gzip"))
        .send()
        .await?;
    Ok((server.await??, response))
}

#[tokio::test]
async fn advertised_codings_are_decoded_by_default_without_changing_the_request() -> TestResult<()>
{
    bounded(async {
        let data = payload();
        let encoded = gzip(&data)?;
        let (head, response) =
            default_exchange(plaintext_client()?, http1_response("gzip", &encoded)).await?;
        assert_eq!(
            response_info(&response)?.decoded_content_codings(),
            [ContentCoding::Gzip]
        );
        assert_eq!(response.bytes().await?.body(), &data);

        let raw = Client::builder(ClientProfile::new(tls_settings()))
            .content_decoding(ContentDecoding::none())
            .build()?;
        let (raw_head, response) = default_exchange(raw, http1_response("gzip", &encoded)).await?;
        assert_eq!(response.bytes().await?.body(), &encoded);
        let lines = |head: &[u8]| -> Vec<String> {
            String::from_utf8_lossy(head)
                .lines()
                .filter(|line| !line.starts_with("Host:"))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(lines(&head), lines(&raw_head));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn default_decoding_returns_codings_it_did_not_advertise_as_received() -> TestResult<()> {
    bounded(async {
        for coding in ["br", "compress", "gzip, gzip, gzip, gzip"] {
            let (_, response) =
                default_exchange(plaintext_client()?, http1_response(coding, b"opaque")).await?;
            assert!(
                response_info(&response)?
                    .decoded_content_codings()
                    .is_empty(),
                "{coding}"
            );
            assert_eq!(response.bytes().await?.body(), &b"opaque"[..], "{coding}");
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn default_decoded_bytes_are_capped_at_the_response_body_limit() -> TestResult<()> {
    bounded(async {
        let data = payload();
        let client = Client::builder(ClientProfile::new(tls_settings()))
            .response_body_limit(data.len() - 1)
            .build()?;
        let (_, response) = default_exchange(client, http1_response("gzip", &gzip(&data)?)).await?;
        let error = response.bytes().await.err().ok_or("cap ignored")?;
        assert_eq!(error.kind(), ResponseReadErrorKind::BodyLimit);
        assert_eq!(error.body_limit(), Some(data.len() - 1));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_default_limit_does_not_cap_streaming_or_explicit_collection_of_coded_bodies()
-> TestResult<()> {
    bounded(async {
        // Larger decoded than the default 16 MiB reading limit.
        let data = vec![b'x'; phantom::DEFAULT_RESPONSE_BODY_LIMIT + (4 << 20)];
        let encoded = gzip(&data)?;

        let (_, response) =
            default_exchange(plaintext_client()?, http1_response("gzip", &encoded)).await?;
        let collected = response.into_body().collect_with_limit(data.len()).await?;
        assert_eq!(collected.len(), data.len());

        let (_, response) =
            default_exchange(plaintext_client()?, http1_response("gzip", &encoded)).await?;
        let mut body = response.into_body();
        let mut streamed = 0;
        while let Some(frame) = body.frame().await {
            if let Ok(frame) = frame?.into_data() {
                streamed += frame.len();
            }
        }
        assert_eq!(streamed, data.len());

        let (_, response) =
            default_exchange(plaintext_client()?, http1_response("gzip", &encoded)).await?;
        let error = response.bytes().await.err().ok_or("limit ignored")?;
        assert_eq!(error.kind(), ResponseReadErrorKind::BodyLimit);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn template_protocol_lists_that_differ_each_decode_their_own_coding() -> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let data = payload();
        let encoded = gzip(&data)?;
        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(stream, vec![http1_response("gzip", &encoded)]).await
        });
        let mut template = firefox::v157_windows_navigation_template();
        template.http1_fields = vec![RequestField::literal("accept-encoding", "gzip")];
        template.http2_fields = vec![RequestField::literal("accept-encoding", "br")];
        template.http3_fields = None;
        let profile = ClientProfile::new(tls_settings()).with_request_template(template);
        let response = Client::builder(profile)
            .build()?
            .get(&format!("http://{address}/coded"))?
            .protocol(HttpProtocol::Http1)
            .send()
            .await?;
        server.await??;
        assert_eq!(response.bytes().await?.body(), &data);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn enabling_decoding_leaves_request_head_bytes_unchanged() -> TestResult<()> {
    bounded(async {
        let encoded = gzip(&payload())?;
        let (plain_head, _) = plaintext_exchange(
            http1_response("gzip", &encoded),
            "gzip, br",
            ContentDecoding::none(),
        )
        .await?;
        let (decoding_head, _) = plaintext_exchange(
            http1_response("gzip", &encoded),
            "gzip, br",
            ContentDecoding::advertised(DECODED_LIMIT),
        )
        .await?;
        let normalize = |head: Vec<u8>| -> TestResult<String> {
            let head = String::from_utf8(head)?;
            Ok(head
                .lines()
                .filter(|line| !line.to_ascii_lowercase().starts_with("host:"))
                .collect::<Vec<_>>()
                .join("\n"))
        };
        assert_eq!(normalize(plain_head)?, normalize(decoding_head)?);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http1_gzip_response_is_decoded_when_advertised() -> TestResult<()> {
    bounded(async {
        let data = payload();
        let encoded = gzip(&data)?;
        let (head, response) = plaintext_exchange(
            http1_response("gzip", &encoded),
            "gzip",
            ContentDecoding::advertised(DECODED_LIMIT),
        )
        .await?;
        assert!(String::from_utf8(head)?.contains("Accept-Encoding: gzip\r\n"));
        assert_eq!(
            response_info(&response)?.decoded_content_codings(),
            [ContentCoding::Gzip]
        );
        assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            encoded.len().to_string().as_str()
        );
        let body = response.into_body().collect_with_limit(usize::MAX).await?;
        assert_eq!(body, data);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http2_brotli_response_is_decoded_when_advertised() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        let data = payload();
        let encoded = brotli(&data)?;
        let server = tokio::spawn(async move {
            let stream = accept_tls(listener, acceptor).await?;
            let mut connection = ::http2::server::handshake(stream).await?;
            let (_request, mut respond) = connection
                .accept()
                .await
                .ok_or("connection closed before request")??;
            let response = Response::builder()
                .status(StatusCode::OK)
                .header("content-encoding", "br")
                .body(())?;
            let mut send = respond.send_response(response, false)?;
            let (first, second) = encoded.split_at(encoded.len() / 2);
            send.send_data(Bytes::copy_from_slice(first), false)?;
            send.send_data(Bytes::copy_from_slice(second), true)?;
            std::future::poll_fn(|context| connection.poll_closed(context)).await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        });

        let client = tls_support::test_client(&identity, true)?;
        let response = client
            .get(&format!("https://{address}/coded"))?
            .protocol(HttpProtocol::Http2)
            .header(RequestHeader::new("accept-encoding", "br"))
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        assert_eq!(
            response_info(&response)?.decoded_content_codings(),
            [ContentCoding::Brotli]
        );
        let body = response.into_body().collect_with_limit(usize::MAX).await?;
        assert_eq!(body, data);
        drop(client);
        server.await??;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn http3_zstd_response_is_decoded_when_advertised() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let (address, endpoint) = h3_support::server_endpoint(&identity)?;
        let data = payload();
        let encoded = zstd(&data)?;
        let (done, done_received) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (_request, mut stream, _connection) = h3_support::accept_request(&endpoint).await?;
            stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-encoding", "zstd")
                        .body(())?,
                )
                .await?;
            stream.send_data(Bytes::from(encoded)).await?;
            stream.finish().await?;
            done_received.await.map_err(std::io::Error::other)?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        });

        let mut tcp_tls = tls_settings();
        tcp_tls.alpn_protocols = vec![Box::from(&b"http/1.1"[..])];
        let profile = ClientProfile::new(tcp_tls).with_http3(h3_support::client_settings());
        let client = Client::builder(profile)
            .add_root_certificate_der(identity.root_der.clone())
            .build()?;
        let response = client
            .get(&format!("https://{address}/coded"))?
            .protocol(HttpProtocol::Http3)
            .header(RequestHeader::new("accept-encoding", "zstd"))
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        assert_eq!(
            response_info(&response)?.decoded_content_codings(),
            [ContentCoding::Zstd]
        );
        let body = response.into_body().collect_with_limit(usize::MAX).await?;
        assert_eq!(body, data);
        let _ = done.send(());
        server.await??;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn collect_with_limit_counts_decoded_bytes() -> TestResult<()> {
    bounded(async {
        let data = payload();
        let encoded = gzip(&data)?;
        assert!(encoded.len() < data.len());
        let (_, response) = plaintext_exchange(
            http1_response("gzip", &encoded),
            "gzip",
            ContentDecoding::advertised(DECODED_LIMIT),
        )
        .await?;
        let Err(error) = response
            .into_body()
            .collect_with_limit(data.len() - 1)
            .await
        else {
            return Err("decoded body beyond the collection limit was accepted".into());
        };
        assert_eq!(error.kind(), RequestErrorKind::ResponseBodyLimit);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn decoded_limit_reports_response_body_limit_kind() -> TestResult<()> {
    bounded(async {
        let data = payload();
        let (_, response) = plaintext_exchange(
            http1_response("gzip", &gzip(&data)?),
            "gzip",
            ContentDecoding::advertised(u64::try_from(data.len())? - 1),
        )
        .await?;
        assert_eq!(
            body_error_kind(response).await?,
            RequestErrorKind::ResponseBodyLimit
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn unadvertised_coding_fails_on_first_body_poll_with_head_visible() -> TestResult<()> {
    bounded(async {
        let (_, response) = plaintext_exchange(
            http1_response("br", &brotli(&payload())?),
            "gzip",
            ContentDecoding::advertised(DECODED_LIMIT),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_ENCODING], "br");
        assert!(
            response_info(&response)?
                .decoded_content_codings()
                .is_empty()
        );
        assert_eq!(
            body_error_kind(response).await?,
            RequestErrorKind::ContentDecoding
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn unknown_coding_fails_closed() -> TestResult<()> {
    bounded(async {
        for coding in ["compress", "identity, gzip", "gzip, gzip, gzip, gzip"] {
            let (_, response) = plaintext_exchange(
                http1_response(coding, b"opaque"),
                "*",
                ContentDecoding::advertised(DECODED_LIMIT),
            )
            .await?;
            assert_eq!(
                body_error_kind(response).await?,
                RequestErrorKind::ContentDecoding,
                "{coding}"
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn invalid_accept_encoding_fails_before_network_io_only_when_decoding_enabled()
-> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let client = plaintext_client()?;
        let Err(error) = client
            .get(&format!("http://{address}/coded"))?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("accept-encoding", "gzip;q=2"))
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await
        else {
            return Err("malformed Accept-Encoding was sent".into());
        };
        assert_eq!(error.kind(), RequestErrorKind::InvalidHeader);
        assert!(
            timeout(NO_CONNECTION_WINDOW, listener.accept())
                .await
                .is_err(),
            "invalid request opened a connection"
        );

        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(stream, vec![http1_response("identity", b"plain")]).await
        });
        let response = client
            .get(&format!("http://{address}/coded"))?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("accept-encoding", "gzip;q=2"))
            .send()
            .await?;
        assert_eq!(
            response.into_body().collect_with_limit(usize::MAX).await?,
            &b"plain"[..]
        );
        server.await??;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn head_204_and_304_with_content_encoding_complete_empty() -> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(
                stream,
                vec![
                    b"HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\nContent-Length: 10\r\n\r\n"
                        .to_vec(),
                    b"HTTP/1.1 204 No Content\r\nContent-Encoding: compress\r\n\r\n".to_vec(),
                    b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: compress\r\n\r\n".to_vec(),
                ],
            )
            .await
        });
        let client = plaintext_client()?;
        for method in [Method::HEAD, Method::GET, Method::GET] {
            let response = client
                .request(method, &format!("http://{address}/"))?
                .protocol(HttpProtocol::Http1)
                .header(RequestHeader::new("accept-encoding", "gzip"))
                .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
                .send()
                .await?;
            assert!(
                response_info(&response)?
                    .decoded_content_codings()
                    .is_empty()
            );
            assert!(response.into_body().collect_with_limit(0).await?.is_empty());
        }
        server.await??;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn malformed_gzip_body_fails_and_next_http1_request_uses_new_connection() -> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let mut malformed = gzip(&payload())?;
        malformed.extend_from_slice(b"garbage");
        let (release, released) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut first = accept_plaintext(&listener).await?;
            read_head(&mut first).await?;
            // Bytes after the gzip member fail decoding while the declared
            // length keeps the wire body incomplete.
            first
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                        malformed.len() + 1024
                    )
                    .as_bytes(),
                )
                .await?;
            first.write_all(&malformed).await?;
            first.flush().await?;
            released.await.map_err(std::io::Error::other)?;
            let second = accept_plaintext(&listener).await?;
            serve_http1(second, vec![http1_response("identity", b"fresh")]).await?;
            drop(first);
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        });

        let client = plaintext_client()?;
        let response = client
            .get(&format!("http://{address}/first"))?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("accept-encoding", "gzip"))
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        assert_eq!(
            body_error_kind(response).await?,
            RequestErrorKind::ContentDecoding
        );
        let _ = release.send(());

        let response = client
            .get(&format!("http://{address}/second"))?
            .protocol(HttpProtocol::Http1)
            .send()
            .await?;
        assert_eq!(
            response.into_body().collect_with_limit(usize::MAX).await?,
            &b"fresh"[..]
        );
        server.await??;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn trailers_follow_all_decoded_data() -> TestResult<()> {
    bounded(async {
        let data = payload();
        let encoded = gzip(&data)?;
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\n\r\n".to_vec();
        for chunk in encoded.chunks(9) {
            response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend_from_slice(chunk);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\nx-checksum: done\r\n\r\n");
        let (_, response) = plaintext_exchange(
            response,
            "gzip",
            ContentDecoding::advertised(DECODED_LIMIT),
        )
        .await?;

        let mut body = response.into_body();
        let mut decoded = Vec::new();
        let mut trailers = None::<HeaderMap>;
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            if trailers.is_some() {
                return Err("frame followed the trailers".into());
            }
            match frame.into_data() {
                Ok(data) => decoded.extend_from_slice(&data),
                Err(frame) => trailers = frame.into_trailers().ok(),
            }
        }
        assert_eq!(decoded, data);
        let trailers = trailers.ok_or("decoded body dropped its trailers")?;
        assert_eq!(trailers.get("x-checksum"), Some(&HeaderValue::from_static("done")));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn redirect_hop_bodies_are_not_decoded_and_final_response_is() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H1_ALPN)?;
        let data = payload();
        let encoded = gzip(&data)?;
        let server = tokio::spawn(async move {
            let (first, _) = listener.accept().await?;
            let first = accept_tls_stream(first, acceptor.clone()).await?;
            let mut redirect = b"HTTP/1.1 302 Found\r\nLocation: /final\r\nConnection: close\r\nContent-Encoding: compress\r\nContent-Length: 6\r\n\r\n".to_vec();
            redirect.extend_from_slice(b"opaque");
            let mut heads = serve_http1(first, vec![redirect]).await?;
            let (second, _) = listener.accept().await?;
            let second = accept_tls_stream(second, acceptor).await?;
            heads.extend(serve_http1(second, vec![http1_response("gzip", &encoded)]).await?);
            Ok::<_, Box<dyn Error + Send + Sync>>(heads)
        });

        let client = tls_support::client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = client
            .get(&format!("https://{address}/start"))?.protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("accept-encoding", "gzip"))
            .content_decoding(ContentDecoding::advertised(DECODED_LIMIT))
            .send()
            .await?;
        let info = response_info(&response)?;
        assert_eq!(info.redirects_followed(), 1);
        assert_eq!(info.decoded_content_codings(), [ContentCoding::Gzip]);
        assert_eq!(
            response.into_body().collect_with_limit(usize::MAX).await?,
            data
        );
        let heads = server.await??;
        assert!(heads[1].starts_with(b"GET /final HTTP/1.1\r\n"));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn total_timeout_interrupts_decoding_of_buffered_input() -> TestResult<()> {
    bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let encoded = zstd(&vec![0_u8; 8 << 20])?;
        let server = tokio::spawn(async move {
            let stream = accept_plaintext(&listener).await?;
            serve_http1(stream, vec![http1_response("zstd", &encoded)]).await
        });
        let response = plaintext_client()?
            .get(&format!("http://{address}/coded"))?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("accept-encoding", "zstd"))
            .content_decoding(ContentDecoding::advertised(u64::MAX))
            .timeouts(
                RequestTimeoutOverrides::disabled()
                    .total(TimeoutOverride::Limit(Duration::from_millis(500))),
            )
            .send()
            .await?;
        let mut body = response.into_body();
        let first = body.frame().await.ok_or("coded body ended early")??;
        assert!(first.is_data());
        server.await??;
        sleep(Duration::from_millis(600)).await;
        let error = loop {
            match body.frame().await {
                Some(Ok(_)) => {}
                Some(Err(error)) => break error,
                None => return Err("decoding outran the total deadline".into()),
            }
        };
        assert_eq!(error.kind(), RequestErrorKind::Timeout);
        Ok(())
    })
    .await
}

#[cfg(feature = "sse")]
#[tokio::test]
async fn sse_stream_still_rejects_compressed_response_with_decoding_enabled() -> TestResult<()> {
    bounded(async {
        let encoded = gzip(b"data: event\n\n")?;
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            encoded.len()
        )
        .into_bytes();
        response.extend_from_slice(&encoded);
        let (_, response) = plaintext_exchange(
            response,
            "gzip",
            ContentDecoding::advertised(DECODED_LIMIT),
        )
        .await?;
        let Err(error) = phantom::SseStream::from_response(response) else {
            return Err("SSE accepted a compressed response".into());
        };
        assert_eq!(error.kind(), phantom::SseErrorKind::UnsupportedContentEncoding);
        Ok(())
    })
    .await
}

async fn bounded<F>(future: F) -> TestResult<()>
where
    F: Future<Output = TestResult<()>>,
{
    timeout(TEST_TIMEOUT, future)
        .await
        .map_err(|_| "content coding test exceeded its deadline")?
}
