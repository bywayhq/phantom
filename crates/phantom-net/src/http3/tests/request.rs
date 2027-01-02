use std::{
    convert::Infallible,
    error::Error,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use h3::ext::{OrderedHeaders, PriorityUpdate, RequestPseudoHeader, RequestPseudoHeaderOrder};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use phantom_profile::{
    Http3PseudoHeader, Http3QpackDecoderStream, Http3QpackEncoderStream, Http3QpackEncoding,
    Http3QpackStreamOrder, Http3Setting, Http3SettingOrder, Http3Settings,
    browser::{chrome, firefox},
};
use tokio::{sync::oneshot, time::timeout};
use tracing::instrument::WithSubscriber;

use super::{
    TestResult, accept_request, client_config, join_server, send_test_request, server_endpoint,
};
use crate::{
    http3::Http3ErrorKind,
    request::{OriginForm, RequestBody, RequestHeader},
    tls::test_support::{TEST_SERVER_NAME, TEST_TIMEOUT, TestIdentity},
    tracing_test::OutcomeSubscriber,
};

const CHROME_FIXTURE: &str = include_str!(
    "../../../../../fixtures/http3/chrome/154.0.8037.58/windows-11-26200/client-startup.txt"
);

#[test]
fn chrome_capture_matches_dynamic_qpack_bytes() -> TestResult<()> {
    let expected = fixture_request_headers()?;
    let (authority, target, headers) = fixture_request_input(&expected)?;
    let request = crate::http3::request::prepare_get(
        &chrome::v154_http3_request(),
        &authority,
        target,
        headers,
    )?;
    let (parts, ()) = request.into_parts();
    let header = h3::proto::headers::Header::request(
        parts.method,
        parts.uri,
        parts.headers,
        parts.extensions,
    )?;
    let fields = header.into_iter().collect::<Vec<_>>();

    assert_eq!(fields.len(), expected.len());
    for (actual, (expected_name, expected_value)) in fields.iter().zip(&expected) {
        assert_eq!(actual.name.as_ref(), expected_name);
        assert_eq!(actual.value.as_ref(), expected_value);
    }

    let mut encoder = h3::qpack::Encoder::default();
    let mut encoder_instructions = BytesMut::new();
    encoder.set_max_table_capacity(
        fixture_value("server_qpack_max_table_capacity")?.parse()?,
        &mut encoder_instructions,
    )?;
    encoder.set_max_blocked_streams(fixture_value("server_qpack_blocked_streams")?.parse()?)?;
    let mut field_section = BytesMut::new();
    let required_insert_count = encoder.encode(
        fixture_value("request_stream_id")?.parse()?,
        &mut field_section,
        &mut encoder_instructions,
        fields,
    )?;

    assert_eq!(required_insert_count, 13);
    assert_eq!(
        encoder_instructions.as_ref(),
        &decode_hex(fixture_value("request_qpack_encoder_stream_prefix_hex")?)?[1..]
    );
    assert_eq!(
        field_section.as_ref(),
        decode_hex(fixture_value("request_headers_payload_hex")?)?
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn chrome_request_matches_captured_qpack_on_a_live_connection() -> TestResult<()> {
    let expected_headers = fixture_request_headers()?;
    let (authority, target, headers) = fixture_request_input(&expected_headers)?;
    let expected_encoder = decode_hex(fixture_value("request_qpack_encoder_stream_prefix_hex")?)?;
    let expected_encoder = expected_encoder
        .strip_prefix(&[0x02])
        .ok_or("fixture QPACK encoder prefix omitted its stream type")?
        .to_vec();
    let expected_frame = decode_hex(fixture_value("request_headers_frame_hex")?)?;

    let identity = TestIdentity::generate()?;
    let client = client_config(&identity)?;
    let (address, endpoint) = server_endpoint(&identity)?;
    let (client_done, done_received) = oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.ok_or("test endpoint closed")?;
        let connection = incoming.await?;
        let mut control = connection.open_uni().await?;
        control
            .write_all(&[0x00, 0x04, 0x05, 0x01, 0x50, 0x00, 0x07, 0x10])
            .await?;
        let mut server_encoder = connection.open_uni().await?;
        server_encoder.write_all(&[0x02]).await?;
        let mut server_decoder = connection.open_uni().await?;
        server_decoder.write_all(&[0x03]).await?;

        let (mut streams, mut response, mut request) =
            accept_chrome_client_request(&connection).await?;
        let mut encoder = vec![0; expected_encoder.len()];
        streams.encoder.read_exact(&mut encoder).await?;
        assert_eq!(encoder, expected_encoder);

        let mut frame = vec![0; expected_frame.len()];
        request.read_exact(&mut frame).await?;
        assert_eq!(frame, expected_frame);
        assert_eq!(request.read_chunk(1, true).await?, None);

        response.write_all(&[0x01, 0x03, 0x00, 0x00, 0xd9]).await?;
        response.finish()?;
        let _ = done_received.await;
        connection.close(quinn::VarInt::from_u32(0), b"");
        drop((control, server_encoder, server_decoder, streams));
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });

    let response = timeout(
        TEST_TIMEOUT,
        crate::http3::send_with_config(
            address,
            TEST_SERVER_NAME,
            client,
            &chrome::v154_http3(),
            &chrome::v154_http3_request(),
            Method::GET,
            &authority,
            target,
            headers,
            crate::http3::Http3SendOptions::default(),
        ),
    )
    .await
    .map_err(|_| "live Chrome QPACK request timed out")??;
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    let _ = client_done.send(());
    join_server(server).await?;
    Ok(())
}

#[test]
fn prepared_get_retains_cross_name_order_and_duplicates() -> TestResult<()> {
    let request = crate::http3::request::prepare_get(
        &chrome::v154_http3_request(),
        "server.phantom.test",
        OriginForm::parse("/ordered")?,
        vec![
            RequestHeader::new("x-repeat", "alpha"),
            RequestHeader::new("x-middle", "between"),
            RequestHeader::new("x-repeat", "beta"),
        ],
    )?;
    let ordered = request
        .extensions()
        .get::<OrderedHeaders>()
        .ok_or("prepared HTTP/3 GET omitted ordered headers")?;
    assert_eq!(
        ordered
            .as_slice()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect::<Vec<_>>(),
        [
            ("x-repeat", b"alpha".as_slice()),
            ("x-middle", b"between".as_slice()),
            ("x-repeat", b"beta".as_slice()),
        ]
    );
    Ok(())
}

#[test]
fn priority_update_comes_from_the_request_priority_field_when_the_profile_sends_one()
-> TestResult<()> {
    let prepared = |settings: &phantom_profile::Http3RequestSettings,
                    fields: &[&str]|
     -> TestResult<Option<Vec<u8>>> {
        let request = crate::http3::request::prepare_get(
            settings,
            "server.phantom.test",
            OriginForm::parse("/")?,
            fields
                .iter()
                .map(|value| RequestHeader::new("priority", value))
                .collect(),
        )?;
        Ok(request
            .extensions()
            .get::<PriorityUpdate>()
            .map(|update| update.as_bytes().to_vec()))
    };
    let firefox_162 = firefox::v162_http3_request();
    // Header values and frame values Firefox 162.0.2 sent together; see
    // fixtures/snapshots/firefox/162.0.2/priority-probe-macos-arm64.
    for (field, frame) in [
        ("u=0, i", &b"u=0,i"[..]),
        ("u=2", b"u=2"),
        ("u=4", b"u=4"),
        ("u=5, i", b"u=5,i"),
        ("i", b"i"),
    ] {
        assert_eq!(prepared(&firefox_162, &[field])?.as_deref(), Some(frame));
    }
    // No field, the default priority, a value Firefox does not write, and a
    // repeated field have no frame.
    for fields in [&[][..], &["u=3"], &["u=8"], &["u=1,i"], &["u=1", "u=2"]] {
        assert_eq!(prepared(&firefox_162, fields)?, None, "{fields:?}");
    }
    assert_eq!(prepared(&firefox::v157_http3_request(), &["u=0, i"])?, None);
    // QUICHE writes the structured-field form, with a space.
    let chromium = chrome::v154_http3_request();
    for (field, frame) in [("u=0, i", &b"u=0, i"[..]), ("u=1, i", b"u=1, i")] {
        assert_eq!(prepared(&chromium, &[field])?.as_deref(), Some(frame));
    }
    assert_eq!(prepared(&chromium, &["u=3"])?, None);
    Ok(())
}

#[test]
fn prepared_body_request_preserves_method_and_content_length_order() -> TestResult<()> {
    let prepared = crate::http3::request::prepare_profiled_request(
        &chrome::v154_http3_request(),
        http::Method::PATCH,
        TEST_SERVER_NAME,
        OriginForm::parse("/body")?,
        vec![RequestHeader::new("x-before", "value")],
        Some(Bytes::from_static(b"payload")),
    )?;
    let (request, body, trailers) = prepared.into_parts();

    assert_eq!(request.method(), http::Method::PATCH);
    assert_eq!(
        body.as_ref()
            .and_then(|body| body.metadata().exact_length()),
        Some(7)
    );
    assert!(trailers.is_none());
    assert_eq!(
        request.headers().get("content-length"),
        Some(&HeaderValue::from_static("7"))
    );
    let ordered = request
        .extensions()
        .get::<OrderedHeaders>()
        .ok_or("prepared body request omitted ordered headers")?;
    assert_eq!(
        ordered
            .as_slice()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect::<Vec<_>>(),
        [
            ("x-before", b"value".as_slice()),
            ("content-length", b"7".as_slice()),
        ]
    );
    Ok(())
}

#[test]
fn explicit_empty_body_remains_distinct_without_synthesized_length() -> TestResult<()> {
    let prepared = crate::http3::request::prepare_profiled_request(
        &chrome::v154_http3_request(),
        http::Method::POST,
        TEST_SERVER_NAME,
        OriginForm::parse("/empty")?,
        Vec::new(),
        Some(Bytes::new()),
    )?;
    let (request, body, trailers) = prepared.into_parts();

    assert!(request.headers().get("content-length").is_none());
    assert_eq!(
        body.as_ref()
            .and_then(|body| body.metadata().exact_length()),
        Some(0)
    );
    assert!(trailers.is_none());
    Ok(())
}

#[test]
fn unknown_length_stream_omits_content_length() -> TestResult<()> {
    let prepared = crate::http3::request::prepare_profiled_request_body(
        &chrome::v154_http3_request(),
        http::Method::POST,
        TEST_SERVER_NAME,
        OriginForm::parse("/stream")?,
        vec![RequestHeader::new("x-before", "value")],
        Some(RequestBody::streaming(UnknownBody)),
    )?;
    let (request, _, _) = prepared.into_parts();

    assert!(request.headers().get("content-length").is_none());
    let ordered = request
        .extensions()
        .get::<OrderedHeaders>()
        .ok_or("streaming request omitted ordered headers")?;
    assert_eq!(ordered.as_slice().len(), 1);
    assert_eq!(ordered.as_slice()[0].0.as_str(), "x-before");
    Ok(())
}

#[test]
fn unknown_length_stream_rejects_caller_content_length() -> TestResult<()> {
    let error = crate::http3::request::prepare_profiled_request_body(
        &chrome::v154_http3_request(),
        http::Method::POST,
        TEST_SERVER_NAME,
        OriginForm::parse("/stream")?,
        vec![RequestHeader::new("content-length", "7")],
        Some(RequestBody::streaming(UnknownBody)),
    )
    .err()
    .ok_or("unknown-length stream accepted content-length")?;

    assert_eq!(error.kind(), Http3ErrorKind::Request);
    Ok(())
}

struct UnknownBody;

impl Body for UnknownBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[test]
fn body_request_rejects_ambiguous_or_incorrect_content_length() -> TestResult<()> {
    let settings = chrome::v154_http3_request();
    for headers in [
        vec![RequestHeader::new("content-length", "6")],
        vec![RequestHeader::new("content-length", "07")],
        vec![
            RequestHeader::new("content-length", "7"),
            RequestHeader::new("content-length", "7"),
        ],
    ] {
        let error = crate::http3::request::prepare_profiled_request(
            &settings,
            http::Method::POST,
            TEST_SERVER_NAME,
            OriginForm::parse("/body")?,
            headers,
            Some(Bytes::from_static(b"payload")),
        )
        .err()
        .ok_or("invalid content-length was accepted")?;
        assert_eq!(error.kind(), Http3ErrorKind::Request);
    }
    Ok(())
}

#[test]
fn exact_caller_content_length_keeps_its_ordered_position() -> TestResult<()> {
    let prepared = crate::http3::request::prepare_profiled_request(
        &chrome::v154_http3_request(),
        http::Method::PUT,
        TEST_SERVER_NAME,
        OriginForm::parse("/body")?,
        vec![
            RequestHeader::new("content-length", "7"),
            RequestHeader::new("x-after", "value"),
        ],
        Some(Bytes::from_static(b"payload")),
    )?;
    let (request, _, _) = prepared.into_parts();
    let ordered = request
        .extensions()
        .get::<OrderedHeaders>()
        .ok_or("prepared body request omitted ordered headers")?;
    assert_eq!(ordered.as_slice()[0].0.as_str(), "content-length");
    assert_eq!(ordered.as_slice()[1].0.as_str(), "x-after");
    Ok(())
}

#[test]
fn interleaved_fields_keep_both_header_views_with_each_cookie_policy() -> TestResult<()> {
    use phantom_profile::Http3CookieCrumbs;

    for policy in [Http3CookieCrumbs::Whole, Http3CookieCrumbs::Split] {
        let mut settings = chrome::v154_http3_request();
        settings.cookie_crumbs = policy;
        let request = crate::http3::request::prepare_get(
            &settings,
            "server.phantom.test",
            OriginForm::parse("/interleaved")?,
            vec![
                RequestHeader::new("x-mark", "first").sensitive(),
                RequestHeader::new("cookie", "a=1; b=2").sensitive(),
                RequestHeader::new("x-after", "kept"),
                RequestHeader::new("x-mark", "second"),
            ],
        )?;
        let mut expected = vec![("x-mark", b"first".as_slice(), true)];
        if policy == Http3CookieCrumbs::Whole {
            expected.push(("cookie", b"a=1; b=2".as_slice(), true));
        } else {
            expected.extend([
                ("cookie", b"a=1".as_slice(), false),
                ("cookie", b"b=2".as_slice(), false),
            ]);
        }
        expected.extend([
            ("x-after", b"kept".as_slice(), false),
            ("x-mark", b"second".as_slice(), false),
        ]);
        let ordered = request
            .extensions()
            .get::<OrderedHeaders>()
            .ok_or("prepared request omitted ordered fields")?;
        assert_eq!(
            ordered
                .as_slice()
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
                .collect::<Vec<_>>(),
            expected
        );
        for name in ["x-mark", "cookie", "x-after"] {
            assert!(
                request
                    .headers()
                    .get_all(name)
                    .iter()
                    .map(|value| { (value.as_bytes(), value.is_sensitive()) })
                    .eq(expected
                        .iter()
                        .filter(|field| field.0 == name)
                        .map(|field| (field.1, field.2)))
            );
        }
    }
    Ok(())
}

#[test]
fn sensitive_fields_reach_semantic_and_ordered_qpack_inputs() -> TestResult<()> {
    let request = crate::http3::request::prepare_get(
        &chrome::v154_http3_request(),
        "server.phantom.test",
        OriginForm::parse("/sensitive")?,
        vec![RequestHeader::new("authorization", "secret=value").sensitive()],
    )?;
    let semantic = request
        .headers()
        .get("authorization")
        .ok_or("prepared HTTP/3 GET omitted semantic authorization")?;
    let ordered = request
        .extensions()
        .get::<OrderedHeaders>()
        .ok_or("prepared HTTP/3 GET omitted ordered headers")?;

    assert!(semantic.is_sensitive());
    assert!(ordered.as_slice()[0].1.is_sensitive());
    Ok(())
}

#[test]
fn split_cookie_crumbs_keep_their_position_and_drop_sensitivity() -> TestResult<()> {
    let request = crate::http3::request::prepare_get(
        &chrome::v154_http3_request(),
        "server.phantom.test",
        OriginForm::parse("/crumbs")?,
        vec![
            RequestHeader::new("x-before", "1"),
            RequestHeader::new("cookie", "a=1; b=2;c=3").sensitive(),
            RequestHeader::new("x-after", "2"),
        ],
    )?;
    let ordered = request
        .extensions()
        .get::<OrderedHeaders>()
        .ok_or("prepared HTTP/3 GET omitted ordered headers")?
        .as_slice()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
        .collect::<Vec<_>>();
    assert_eq!(
        ordered,
        [
            ("x-before", b"1".as_slice(), false),
            ("cookie", b"a=1".as_slice(), false),
            ("cookie", b"b=2".as_slice(), false),
            ("cookie", b"c=3".as_slice(), false),
            ("x-after", b"2".as_slice(), false),
        ]
    );
    assert_eq!(request.headers().get_all("cookie").iter().count(), 3);
    Ok(())
}

#[test]
fn split_cookie_keeps_empty_crumbs_and_untrimmed_edges() -> TestResult<()> {
    // Chromium's `ValueSplittingHeaderList` splits at every `;`, skips one
    // space after it, and trims nothing else.
    for (joined, expected) in [
        ("a=1;;b=2", vec!["a=1", "", "b=2"]),
        ("a=1;", vec!["a=1", ""]),
        ("a=1; ", vec!["a=1", ""]),
        (" a=1; b=2", vec![" a=1", "b=2"]),
        ("a=1;  b=2", vec!["a=1", " b=2"]),
    ] {
        let request = crate::http3::request::prepare_get(
            &chrome::v154_http3_request(),
            "server.phantom.test",
            OriginForm::parse("/crumbs")?,
            vec![RequestHeader::new("cookie", joined)],
        )?;
        let crumbs = request
            .extensions()
            .get::<OrderedHeaders>()
            .ok_or("prepared HTTP/3 GET omitted ordered headers")?
            .as_slice()
            .iter()
            .map(|(_, value)| value.to_str())
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(crumbs, expected, "{joined:?}");
    }
    Ok(())
}

#[test]
fn prepared_trailers_retain_order_duplicates_and_sensitivity() -> TestResult<()> {
    let prepared = crate::http3::request::prepare_profiled_request_body_with_trailers(
        &chrome::v154_http3_request(),
        http::Method::POST,
        TEST_SERVER_NAME,
        OriginForm::parse("/trailers")?,
        Vec::new(),
        None,
        vec![
            RequestHeader::new("x-repeat", "alpha"),
            RequestHeader::new("x-middle", "secret").sensitive(),
            RequestHeader::new("x-repeat", "beta"),
        ],
    )?;
    let (_, body, trailers) = prepared.into_parts();
    assert!(body.is_none());
    let (fields, ordered) = trailers
        .ok_or("prepared request omitted trailers")?
        .into_parts();
    assert_eq!(
        ordered
            .as_slice()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
            .collect::<Vec<_>>(),
        [
            ("x-repeat", b"alpha".as_slice(), false),
            ("x-middle", b"secret".as_slice(), true),
            ("x-repeat", b"beta".as_slice(), false),
        ]
    );
    assert_eq!(fields.get_all("x-repeat").iter().count(), 2);
    assert!(
        fields
            .get("x-middle")
            .is_some_and(HeaderValue::is_sensitive)
    );
    Ok(())
}

#[test]
fn invalid_static_trailers_fail_during_preparation() -> TestResult<()> {
    let body = crate::request::RequestBody::streaming_with_trailers(
        http_body_util::Empty::<Bytes>::new(),
        vec![crate::request::RequestTrailerName::new("x-dynamic")],
    );
    let error = crate::http3::request::validate_profiled_request_body_with_trailers(
        &chrome::v154_http3_request(),
        http::Method::POST,
        TEST_SERVER_NAME,
        OriginForm::parse("/trailers")?,
        &[],
        Some(body.metadata()),
        Vec::new(),
    )
    .err()
    .ok_or("metadata-only validation accepted body-produced trailers")?;
    assert_eq!(error.kind(), Http3ErrorKind::Request);

    for trailer in [
        RequestHeader::new("bad(name", "value"),
        RequestHeader::new("bad name", "value"),
        RequestHeader::new("x-field", b"value\r\ninjected"),
        RequestHeader::new("content-length", "0"),
        RequestHeader::new("te", "trailers"),
        RequestHeader::new("connection", "close"),
        RequestHeader::new("authorization", "secret"),
        RequestHeader::new("cache-control", "no-cache"),
        RequestHeader::new("content-encoding", "gzip"),
        RequestHeader::new("content-range", "bytes 0-1/2"),
        RequestHeader::new("content-type", "text/plain"),
        RequestHeader::new("max-forwards", "1"),
        RequestHeader::new("proxy-authorization", "Basic c2VjcmV0"),
        RequestHeader::new("set-cookie", "a=b"),
    ] {
        let error = crate::http3::request::prepare_profiled_request_body_with_trailers(
            &chrome::v154_http3_request(),
            http::Method::POST,
            TEST_SERVER_NAME,
            OriginForm::parse("/trailers")?,
            Vec::new(),
            None,
            vec![trailer],
        )
        .err()
        .ok_or("invalid static trailer was accepted")?;
        assert_eq!(error.kind(), Http3ErrorKind::Request);
    }

    let too_many = (0..=crate::http3::request::MAX_REQUEST_HEADERS)
        .map(|index| RequestHeader::new(format!("x-trailer-{index}"), "v"))
        .collect();
    let too_large = vec![RequestHeader::new(
        "x-large",
        vec![b'a'; crate::http3::request::MAX_REQUEST_HEADER_BYTES],
    )];
    for trailers in [too_many, too_large] {
        let error = crate::http3::request::prepare_profiled_request_body_with_trailers(
            &chrome::v154_http3_request(),
            http::Method::POST,
            TEST_SERVER_NAME,
            OriginForm::parse("/trailers")?,
            Vec::new(),
            None,
            trailers,
        )
        .err()
        .ok_or("oversized static trailers were accepted")?;
        assert_eq!(error.kind(), Http3ErrorKind::Request);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn rejects_disagreeing_order_extensions_before_connecting() -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let mut ordinary = Request::get("https://server.phantom.test/")
        .header("x-field", "semantic")
        .body(())?;
    ordinary.extensions_mut().insert(OrderedHeaders::new(vec![(
        "x-field".parse()?,
        HeaderValue::from_static("different"),
    )]));

    let mut pseudo = Request::get("https://server.phantom.test/").body(())?;
    pseudo
        .extensions_mut()
        .insert(RequestPseudoHeaderOrder::new(vec![
            RequestPseudoHeader::Method,
            RequestPseudoHeader::Method,
            RequestPseudoHeader::Scheme,
            RequestPseudoHeader::Path,
        ]));

    let mut sensitive = Request::get("https://server.phantom.test/").body(())?;
    let mut semantic_value = HeaderValue::from_static("same");
    semantic_value.set_sensitive(true);
    sensitive.headers_mut().insert("x-field", semantic_value);
    sensitive.extensions_mut().insert(OrderedHeaders::new(vec![(
        "x-field".parse()?,
        HeaderValue::from_static("same"),
    )]));

    let mut missing = Request::get("https://server.phantom.test/")
        .header("x-field", "semantic")
        .body(())?;
    missing
        .extensions_mut()
        .insert(OrderedHeaders::new(Vec::new()));

    let mut extra = Request::get("https://server.phantom.test/").body(())?;
    extra.extensions_mut().insert(OrderedHeaders::new(vec![(
        "x-field".parse()?,
        HeaderValue::from_static("extra"),
    )]));

    let mut reordered = Request::get("https://server.phantom.test/").body(())?;
    reordered
        .headers_mut()
        .append("x-field", HeaderValue::from_static("first"));
    reordered
        .headers_mut()
        .append("x-field", HeaderValue::from_static("second"));
    reordered.extensions_mut().insert(OrderedHeaders::new(vec![
        ("x-field".parse()?, HeaderValue::from_static("second")),
        ("x-field".parse()?, HeaderValue::from_static("first")),
    ]));

    for request in [ordinary, pseudo, sensitive, missing, extra, reordered] {
        let result = send_test_request(
            "127.0.0.1:9".parse()?,
            TEST_SERVER_NAME,
            client_config(&identity)?,
            request,
        )
        .await;
        let error = match result {
            Ok(_) => return Err("disagreeing order metadata reached the network".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), Http3ErrorKind::Request);
    }
    Ok(())
}

#[test]
fn preflight_matches_dispatch_when_split_cookies_exceed_map_capacity() -> TestResult<()> {
    let mut settings = chrome::v154_http3_request();
    settings.cookie_crumbs = phantom_profile::Http3CookieCrumbs::Split;
    let headers = vec![RequestHeader::new("cookie", ";".repeat(32_760))];
    let preflight = expected_http3_error(
        crate::http3::request::validate_profiled_request_body(
            &settings,
            Method::GET,
            TEST_SERVER_NAME,
            OriginForm::parse("/")?,
            &headers,
            None,
        ),
        "preflight accepted an oversized split list",
    )?;
    let dispatch = expected_http3_error(
        crate::http3::request::prepare_get(
            &settings,
            TEST_SERVER_NAME,
            OriginForm::parse("/")?,
            headers,
        ),
        "dispatch accepted an oversized split list",
    )?;
    assert_eq!(preflight.to_string(), dispatch.to_string());
    Ok(())
}

#[test]
fn ordered_get_rejects_invalid_input_before_network_setup() -> TestResult<()> {
    let settings = chrome::v154_http3_request();
    let cases = [
        (
            "user@server.phantom.test",
            vec![],
            "authority containing userinfo",
        ),
        (
            TEST_SERVER_NAME,
            vec![RequestHeader::new("bad(name", "value")],
            "delimiter in field name",
        ),
        (
            TEST_SERVER_NAME,
            vec![RequestHeader::new("bad name", "value")],
            "invalid field name",
        ),
        (
            TEST_SERVER_NAME,
            vec![RequestHeader::new("x-field", b"value\r\ninjected")],
            "invalid field value",
        ),
        (
            TEST_SERVER_NAME,
            vec![RequestHeader::new("te", "Trailers")],
            "invalid TE value",
        ),
        (
            TEST_SERVER_NAME,
            vec![RequestHeader::new("content-length", "1")],
            "nonzero content length",
        ),
    ];
    for (authority, headers, description) in cases {
        let preflight = expected_http3_error(
            crate::http3::request::validate_profiled_request_body(
                &settings,
                Method::GET,
                authority,
                OriginForm::parse("/")?,
                &headers,
                None,
            ),
            description,
        )?;
        let error = expected_http3_error(
            crate::http3::request::prepare_get(
                &settings,
                authority,
                OriginForm::parse("/")?,
                headers,
            ),
            description,
        )?;
        assert_eq!(preflight.to_string(), error.to_string(), "{description}");
        assert_eq!(error.kind(), Http3ErrorKind::Request, "{description}");
    }

    for forbidden in [
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "trailer",
    ] {
        let error = expected_http3_error(
            crate::http3::request::prepare_get(
                &settings,
                TEST_SERVER_NAME,
                OriginForm::parse("/")?,
                vec![RequestHeader::new(forbidden, "value")],
            ),
            "forbidden HTTP/3 field was accepted",
        )?;
        assert_eq!(error.kind(), Http3ErrorKind::Request, "{forbidden}");
    }

    let too_many = (0..=crate::http3::request::MAX_REQUEST_HEADERS)
        .map(|index| RequestHeader::new(format!("x-{index}"), "v"))
        .collect();
    let error = expected_http3_error(
        crate::http3::request::prepare_get(
            &settings,
            TEST_SERVER_NAME,
            OriginForm::parse("/")?,
            too_many,
        ),
        "request header count limit was not enforced",
    )?;
    assert_eq!(error.kind(), Http3ErrorKind::Request);

    let error = expected_http3_error(
        crate::http3::request::prepare_get(
            &settings,
            TEST_SERVER_NAME,
            OriginForm::parse("/")?,
            vec![RequestHeader::new(
                "x-large",
                vec![b'a'; crate::http3::request::MAX_REQUEST_HEADER_BYTES],
            )],
        ),
        "request header byte limit was not enforced",
    )?;
    assert_eq!(error.kind(), Http3ErrorKind::Request);
    Ok(())
}

#[test]
fn raw_send_rejects_trailers_before_runtime_or_capture_attachment() -> TestResult<()> {
    use std::future::Future as _;

    let identity = TestIdentity::generate()?;
    let client = client_config(&identity)?;
    let settings = chrome::v154_http3();
    let request_settings = chrome::v154_http3_request();
    #[cfg(feature = "qlog")]
    let capture = crate::http3::QlogCapture::new(
        std::num::NonZeroUsize::new(4096).ok_or("capture bound must be nonzero")?,
    );
    let options = crate::http3::Http3SendOptions {
        body: Some(Bytes::from_static(b"payload")),
        trailers: vec![RequestHeader::new("content-length", "7")],
        #[cfg(feature = "qlog")]
        qlog: Some(capture.clone()),
    };
    let mut send = std::pin::pin!(crate::http3::send_with_config(
        "127.0.0.1:9".parse()?,
        TEST_SERVER_NAME,
        client,
        &settings,
        &request_settings,
        Method::POST,
        TEST_SERVER_NAME,
        OriginForm::parse("/trailers")?,
        Vec::new(),
        options,
    ));
    let mut context = Context::from_waker(std::task::Waker::noop());
    match send.as_mut().poll(&mut context) {
        Poll::Ready(Err(error)) => assert_eq!(error.kind(), Http3ErrorKind::Request),
        _ => return Err("invalid trailers reached runtime setup".into()),
    }
    #[cfg(feature = "qlog")]
    drop(capture.attach()?);
    Ok(())
}

#[test]
fn raw_send_options_debug_omits_body_and_trailer_values() {
    let options = crate::http3::Http3SendOptions {
        body: Some(Bytes::from_static(b"private-upload")),
        trailers: vec![RequestHeader::new("x-private-name", "private-token")],
        #[cfg(feature = "qlog")]
        qlog: None,
    };
    let debug = format!("{options:?}");
    for secret in ["private-upload", "x-private-name", "private-token"] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("body_bytes: Some(14)"));
    assert!(debug.contains("trailer_count: 1"));
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_ordered_get_is_traced_before_connecting() -> TestResult<()> {
    OutcomeSubscriber::install_dynamic_callsite_fallback();
    let identity = TestIdentity::generate()?;
    let subscriber = OutcomeSubscriber::default();
    let result = crate::http3::send_with_config(
        "127.0.0.1:9".parse()?,
        TEST_SERVER_NAME,
        client_config(&identity)?,
        &chrome::v154_http3(),
        &chrome::v154_http3_request(),
        Method::GET,
        "user@server.phantom.test",
        OriginForm::parse("/")?,
        Vec::new(),
        crate::http3::Http3SendOptions::default(),
    )
    .with_subscriber(subscriber.dispatch())
    .await;

    let error = expected_http3_error(result, "invalid authority unexpectedly reached the network")?;
    assert_eq!(error.kind(), Http3ErrorKind::Request);
    assert_eq!(subscriber.outcomes_for("http3.request.prepare"), ["error"]);
    assert_eq!(
        subscriber.error_kinds_for("http3.request.prepare"),
        ["request"]
    );
    assert!(subscriber.outcomes_for("http3.response_head").is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn request_errors_precede_profile_errors() -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let client = client_config(&identity)?;
    let invalid_settings = Http3Settings {
        connection_reuse: phantom_profile::Http3ConnectionReuse::SameOrigin,
        misdirected_request: phantom_profile::Http3MisdirectedRequest::ReturnResponse,
        alt_svc_validation: phantom_profile::Http3AltSvcValidation::OnRequest,
        initial_settings: vec![Http3Setting::QpackMaxTableCapacity(1 << 30)],
        setting_order: Http3SettingOrder::Fixed,
        qpack_encoding: Http3QpackEncoding::Stateless,
        qpack_decoder_stream: Http3QpackDecoderStream::Eager,
        qpack_encoder_stream: Http3QpackEncoderStream::Eager,
        qpack_stream_order: Http3QpackStreamOrder::EncoderFirst,
        reserved_frame_after_settings: phantom_profile::Http3ReservedFrame::Omit,
    };
    let mut invalid_request_settings = chrome::v154_http3_request();
    invalid_request_settings.pseudo_header_order[3] = Http3PseudoHeader::Method;

    let error = expected_http3_error(
        crate::http3::send_with_config(
            "127.0.0.1:9".parse()?,
            TEST_SERVER_NAME,
            Arc::clone(&client),
            &invalid_settings,
            &invalid_request_settings,
            Method::GET,
            "user@server.phantom.test",
            OriginForm::parse("/")?,
            Vec::new(),
            crate::http3::Http3SendOptions::default(),
        )
        .await,
        "mixed-invalid ordered request unexpectedly reached the network",
    )?;
    assert_eq!(error.kind(), Http3ErrorKind::Request);

    let error = expected_http3_error(
        crate::http3::send_with_config(
            "127.0.0.1:9".parse()?,
            TEST_SERVER_NAME,
            client,
            &invalid_settings,
            &chrome::v154_http3_request(),
            http::Method::POST,
            "server.phantom.test",
            OriginForm::parse("/")?,
            vec![RequestHeader::new("content-length", "3")],
            crate::http3::Http3SendOptions {
                body: Some(Bytes::from_static(b"body")),
                trailers: Vec::new(),
                #[cfg(feature = "qlog")]
                qlog: None,
            },
        )
        .await,
        "mixed-invalid request with a body unexpectedly reached the network",
    )?;
    assert_eq!(error.kind(), Http3ErrorKind::Request);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn ordered_get_completes_with_duplicate_fields() -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let client = client_config(&identity)?;
    let (address, endpoint) = server_endpoint(&identity)?;
    let (client_done, done_received) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (request, mut stream, _connection) = accept_request(&endpoint).await?;
        assert_eq!(request.uri().path(), "/ordered");
        assert_eq!(
            request
                .headers()
                .get_all("x-repeat")
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>(),
            [b"alpha".as_slice(), b"beta".as_slice()]
        );
        stream
            .send_response(
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(())?,
            )
            .await?;
        stream.finish().await?;
        let _ = done_received.await;
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });

    let settings = chrome::v154_http3();
    let request_settings = chrome::v154_http3_request();
    let response = timeout(
        TEST_TIMEOUT,
        crate::http3::send_with_config(
            address,
            TEST_SERVER_NAME,
            client,
            &settings,
            &request_settings,
            Method::GET,
            &format!("{TEST_SERVER_NAME}:{}", address.port()),
            OriginForm::parse("/ordered")?,
            vec![
                RequestHeader::new("x-repeat", "alpha"),
                RequestHeader::new("x-middle", "between"),
                RequestHeader::new("x-repeat", "beta"),
            ],
            crate::http3::Http3SendOptions::default(),
        ),
    )
    .await
    .map_err(|_| "ordered HTTP/3 GET timed out")??;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    drop(response);
    let _ = client_done.send(());
    join_server(server).await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn one_shot_request_with_body_uses_the_ordered_profile_path() -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let client = client_config(&identity)?;
    let (address, endpoint) = server_endpoint(&identity)?;
    let (client_done, done_received) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (request, mut stream, _connection) = accept_request(&endpoint).await?;
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/ordered-post");
        assert_eq!(
            request
                .headers()
                .get_all("x-repeat")
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>(),
            [b"alpha".as_slice(), b"beta".as_slice()]
        );
        assert_eq!(
            request.headers().get("content-length"),
            Some(&HeaderValue::from_static("4"))
        );
        let mut body = BytesMut::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            let remaining = chunk.remaining();
            body.extend_from_slice(&chunk.copy_to_bytes(remaining));
        }
        assert_eq!(body.as_ref(), b"body");
        stream
            .send_response(
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(())?,
            )
            .await?;
        stream.finish().await?;
        let _ = done_received.await;
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });

    let response = timeout(
        TEST_TIMEOUT,
        crate::http3::send_with_config(
            address,
            TEST_SERVER_NAME,
            client,
            &chrome::v154_http3(),
            &chrome::v154_http3_request(),
            http::Method::POST,
            &format!("{TEST_SERVER_NAME}:{}", address.port()),
            OriginForm::parse("/ordered-post")?,
            vec![
                RequestHeader::new("x-repeat", "alpha"),
                RequestHeader::new("x-middle", "between"),
                RequestHeader::new("x-repeat", "beta"),
            ],
            crate::http3::Http3SendOptions {
                body: Some(Bytes::from_static(b"body")),
                trailers: Vec::new(),
                #[cfg(feature = "qlog")]
                qlog: None,
            },
        ),
    )
    .await
    .map_err(|_| "ordered HTTP/3 POST timed out")??;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    drop(response);
    let _ = client_done.send(());
    join_server(server).await?;
    Ok(())
}

fn fixture_request_headers() -> TestResult<Vec<(Vec<u8>, Vec<u8>)>> {
    let count = fixture_value("request_header_count")?.parse::<usize>()?;
    (0..count)
        .map(|index| {
            let line = fixture_value(&format!("request_header_{index}"))?;
            let (name, value) = line
                .split_once(':')
                .ok_or("fixture request header is missing its value")?;
            Ok((decode_hex(name)?, decode_hex(value)?))
        })
        .collect()
}

fn fixture_request_input(
    expected: &[(Vec<u8>, Vec<u8>)],
) -> TestResult<(String, OriginForm, Vec<RequestHeader>)> {
    let authority = std::str::from_utf8(&expected[1].1)?.to_owned();
    let target = OriginForm::parse(std::str::from_utf8(&expected[3].1)?)?;
    let headers = expected[4..]
        .iter()
        .map(|(name, value)| {
            Ok(RequestHeader::new(
                std::str::from_utf8(name)?.to_owned(),
                value,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?;
    Ok((authority, target, headers))
}

struct ChromeClientStreams {
    _control: quinn::RecvStream,
    _decoder: quinn::RecvStream,
    encoder: quinn::RecvStream,
}

/// Accepts the client streams of a Chrome 154 request in their wire order.
///
/// The control stream is client stream 2. The QPACK decoder stream is 6 and
/// carries nothing before the response, so QUIC opens it only implicitly
/// when stream 10 arrives (RFC 9000, section 2.1). The encoder stream is 10,
/// and its type arrives with its first instructions.
async fn accept_chrome_client_request(
    connection: &quinn::Connection,
) -> TestResult<(ChromeClientStreams, quinn::SendStream, quinn::RecvStream)> {
    let mut control = connection.accept_uni().await?;
    if u64::from(control.id()) != 2 || read_stream_varint(&mut control).await? != 0x00 {
        return Err("client stream 2 is not the control stream".into());
    }
    let decoder = connection.accept_uni().await?;
    if u64::from(decoder.id()) != 6 {
        return Err("client opened an unexpected second unidirectional stream".into());
    }
    let mut encoder = connection.accept_uni().await?;
    if u64::from(encoder.id()) != 10 || read_stream_varint(&mut encoder).await? != 0x02 {
        return Err("client stream 10 is not the QPACK encoder stream".into());
    }
    let (response, request) = connection.accept_bi().await?;
    let streams = ChromeClientStreams {
        _control: control,
        _decoder: decoder,
        encoder,
    };
    Ok((streams, response, request))
}

async fn read_stream_varint(stream: &mut quinn::RecvStream) -> TestResult<u64> {
    let mut first = [0];
    stream.read_exact(&mut first).await?;
    let width = 1_usize << (first[0] >> 6);
    let mut encoded = [0; 8];
    encoded[0] = first[0];
    stream.read_exact(&mut encoded[1..width]).await?;
    Ok(encoded[..width]
        .iter()
        .enumerate()
        .fold(0_u64, |value, (index, byte)| {
            let byte = if index == 0 { *byte & 0x3f } else { *byte };
            (value << 8) | u64::from(byte)
        }))
}

fn fixture_value(key: &str) -> TestResult<&'static str> {
    let prefix = format!("{key}=");
    CHROME_FIXTURE
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .ok_or_else(|| format!("fixture is missing {key}").into())
}

fn decode_hex(encoded: &str) -> TestResult<Vec<u8>> {
    if !encoded.len().is_multiple_of(2) {
        return Err("fixture hex value has odd length".into());
    }
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair)?;
            u8::from_str_radix(digits, 16).map_err(Into::into)
        })
        .collect()
}

fn expected_http3_error<T>(
    result: Result<T, crate::http3::Http3Error>,
    message: &str,
) -> TestResult<crate::http3::Http3Error> {
    match result {
        Ok(_) => Err(message.to_owned().into()),
        Err(error) => Ok(error),
    }
}
