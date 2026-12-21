use super::*;
use crate::ffi::hot::Timeout;

const _: extern "C" fn() -> u64 = phantom_go_request_options_version;
const _: unsafe extern "C" fn(
    *const Request,
    *const u8,
    usize,
    *const RequestOptions,
    *mut Reply,
) -> u64 = phantom_go_request_with_options;

const EMPTY: Span = Span {
    pointer: ptr::null(),
    length: 0,
};

fn span(bytes: &[u8]) -> Span {
    Span {
        pointer: bytes.as_ptr(),
        length: bytes.len(),
    }
}

fn options() -> RequestOptions {
    RequestOptions {
        protocol: 0,
        route: 0,
        flags: 0,
        header_hooks: 0,
        hook_phases: 0,
        sse_line: 0,
        sse_event: 0,
        proxy: EMPTY,
        username: EMPTY,
        password: EMPTY,
    }
}

fn request() -> Request {
    Request {
        client: 0,
        method: span(b"GET"),
        url: span(b"http://localhost/"),
        headers: ptr::null(),
        header_count: 0,
        trailers: ptr::null(),
        trailer_count: 0,
        flags: 0,
        expect_continue: 0,
        budget: 0,
        transfer: 0,
        diagnostics: 0,
        prepared_body: 0,
        upload: 0,
        timeouts: [Timeout {
            mode: 0,
            nanoseconds: 0,
        }; 5],
        decoded_maximum: 0,
        redirect_maximum: 0,
        credential_headers: ptr::null(),
        credential_header_count: 0,
        redirect_history: 0,
        retry: ptr::null(),
    }
}

#[test]
fn reports_request_options_version_one() {
    assert_eq!(phantom_go_request_options_version(), 1);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn request_options_layout_matches_the_64_bit_c_contract() {
    use std::mem::offset_of;

    assert_eq!(size_of::<RequestOptions>(), 104);
    assert_eq!(align_of::<RequestOptions>(), 8);
    assert_eq!(offset_of!(RequestOptions, protocol), 0);
    assert_eq!(offset_of!(RequestOptions, route), 8);
    assert_eq!(offset_of!(RequestOptions, flags), 16);
    assert_eq!(offset_of!(RequestOptions, header_hooks), 24);
    assert_eq!(offset_of!(RequestOptions, hook_phases), 32);
    assert_eq!(offset_of!(RequestOptions, sse_line), 40);
    assert_eq!(offset_of!(RequestOptions, sse_event), 48);
    assert_eq!(offset_of!(RequestOptions, proxy), 56);
    assert_eq!(offset_of!(RequestOptions, username), 72);
    assert_eq!(offset_of!(RequestOptions, password), 88);
}

#[test]
fn rejects_bad_options_before_reading_the_request() {
    let mut request = request();
    request.method = Span { length: 1, ..EMPTY };
    let cases = [
        (
            RequestOptions {
                flags: 512,
                ..options()
            },
            "invalid_command",
        ),
        (
            RequestOptions {
                route: 2,
                flags: PROXY_DIGEST,
                proxy: span(b"http://proxy.example"),
                ..options()
            },
            "invalid_proxy_credentials",
        ),
        (
            RequestOptions {
                route: 2,
                flags: PROXY_CREDENTIALS | PROXY_LEGACY_MD5,
                proxy: span(b"http://proxy.example"),
                ..options()
            },
            "invalid_proxy_credentials",
        ),
        (
            RequestOptions {
                route: 1,
                flags: PROXY_CREDENTIALS | PROXY_DIGEST,
                ..options()
            },
            "invalid_proxy_credentials",
        ),
        (
            RequestOptions {
                route: 3,
                flags: PROXY_CREDENTIALS | PROXY_DIGEST,
                proxy: span(b"https://proxy.example/udp/{target_host}/{target_port}/"),
                ..options()
            },
            "conflicting_proxy_route",
        ),
        (
            RequestOptions {
                protocol: 5,
                ..options()
            },
            "invalid_protocol",
        ),
        (
            RequestOptions {
                route: 6,
                ..options()
            },
            "invalid_command",
        ),
        (
            RequestOptions {
                route: 1,
                proxy: span(b"proxy"),
                ..options()
            },
            "invalid_command",
        ),
        (
            RequestOptions {
                flags: PROXY_CREDENTIALS,
                ..options()
            },
            "invalid_proxy_credentials",
        ),
        (
            RequestOptions {
                route: 2,
                username: span(b"name"),
                ..options()
            },
            "invalid_proxy_credentials",
        ),
        (
            RequestOptions {
                route: 2,
                ..options()
            },
            "invalid_proxy_scheme",
        ),
        (
            RequestOptions {
                flags: 8,
                route: 1,
                ..options()
            },
            "invalid_proxy_protocol",
        ),
        (
            RequestOptions {
                header_hooks: 257,
                ..options()
            },
            "invalid_header_hooks",
        ),
        (
            RequestOptions {
                hook_phases: 8,
                ..options()
            },
            "invalid_request_hooks",
        ),
        (
            RequestOptions {
                sse_line: 1,
                ..options()
            },
            "invalid_sse_limits",
        ),
        (
            RequestOptions {
                flags: STREAM_EVENTS,
                sse_line: u64::MAX,
                ..options()
            },
            "invalid_sse_limits",
        ),
    ];
    for (options, expected) in cases {
        let mut reply = Reply::default();
        // SAFETY: Both descriptors and the writable reply live through the
        // call. The malformed method is rejected if ever checked by text.
        let status = unsafe {
            phantom_go_request_with_options(&request, ptr::null(), 0, &options, &mut reply)
        };
        assert_eq!(status, 1);
        assert_eq!(reply.operation, 0);
        assert_eq!(&reply.error.kind[..expected.len()], expected.as_bytes());
        assert_eq!(reply.error.kind[expected.len()], 0);
    }
}

#[test]
fn request_proxy_certificate_requires_https_and_uses_the_shared_budget() {
    let certificate = br#"{"proxy":"https://proxy.example","proxy_client_certificate":0}"#;
    let combined = br#"{"proxy":"https://proxy.example","proxy_client_certificate":0,
            "connect_headers":[{"kind":2,"name":"Host"}]}"#;
    for (route_code, flags, proxy, budget, kind) in [
        (
            0,
            0,
            EMPTY,
            operations::MAX_COMMAND,
            "invalid_proxy_client_certificate",
        ),
        (
            1,
            0,
            EMPTY,
            operations::MAX_COMMAND,
            "invalid_proxy_client_certificate",
        ),
        (
            3,
            0,
            span(certificate),
            operations::MAX_COMMAND,
            "conflicting_proxy_route",
        ),
        (
            2,
            0,
            span(br#"{"proxy":"http://proxy.example","proxy_client_certificate":0}"#),
            operations::MAX_COMMAND,
            "invalid_proxy_client_certificate",
        ),
        (
            2,
            0,
            span(br#"{"proxy":"https://proxy.example","proxy_client_certificate":null}"#),
            operations::MAX_COMMAND,
            "invalid_proxy_client_certificate",
        ),
        (
            2,
            0,
            span(certificate),
            certificate.len(),
            "client_certificate_closed",
        ),
        (
            2,
            PROXY_HTTP2 | PROXY_CONNECT_HEADERS,
            span(combined),
            combined.len(),
            "client_certificate_closed",
        ),
        (
            2,
            0,
            span(certificate),
            certificate.len() - 1,
            "input_limit",
        ),
    ] {
        let options = RequestOptions {
            route: route_code,
            flags: PROXY_CLIENT_CERTIFICATE | flags,
            proxy,
            ..options()
        };
        let mut remaining = budget;
        // SAFETY: Every nonempty span borrows live static bytes.
        let error = unsafe { route(&options, &mut remaining) };
        assert_eq!(error.err().map(|error| error.kind), Some(kind));
    }
}

#[test]
fn speculative_tls_preserves_the_headers_envelope_and_basic_credentials() -> Result<(), Failure> {
    let envelope = br#"{"proxy":"https://proxy.example","connect_headers":[
            {"kind":3,"name":"Proxy-Authorization"},{"kind":2,"name":"Host"}
        ]}"#;
    let mut options = RequestOptions {
        route: 2,
        flags: PROXY_CREDENTIALS | PROXY_CONNECT_HEADERS,
        proxy: span(envelope),
        username: span(b"user"),
        password: span(b"pass"),
        ..options()
    };
    let mut remaining = operations::MAX_COMMAND;
    // SAFETY: The descriptor borrows static route and credential text.
    let sequential = unsafe { route(&options, &mut remaining)? };
    options.flags |= PROXY_SPECULATIVE_TLS;
    remaining = operations::MAX_COMMAND;
    // SAFETY: Every borrowed span is still backed by live static text.
    let speculative = unsafe { route(&options, &mut remaining)? };
    assert!(speculative.is_some());
    assert_ne!(speculative, sequential);
    for (route_code, proxy, flags, kind) in [
        (0, EMPTY, 0, "invalid_connect_strategy"),
        (1, EMPTY, 0, "invalid_connect_strategy"),
        (
            2,
            span(b"socks4://proxy.example"),
            0,
            "invalid_connect_strategy",
        ),
        (2, span(envelope), PROXY_HTTP2, "invalid_connect_strategy"),
        (2, span(envelope), PROXY_DIGEST, "invalid_connect_strategy"),
        (3, span(envelope), 0, "conflicting_proxy_route"),
    ] {
        options.route = route_code;
        options.proxy = proxy;
        options.flags = PROXY_SPECULATIVE_TLS | flags;
        options.username = EMPTY;
        options.password = EMPTY;
        remaining = operations::MAX_COMMAND;
        // SAFETY: Nonempty spans borrow static bytes and remain live.
        let error = unsafe { route(&options, &mut remaining) }.err();
        assert_eq!(error.map(|error| error.kind), Some(kind));
    }
    Ok(())
}

#[test]
fn request_connect_headers_requires_an_explicit_ordinary_proxy_and_shares_text_budget()
-> Result<(), Failure> {
    let envelope = br#"{"proxy":"https://proxy.example","connect_headers":[
            {"kind":2,"name":"Host"},{"kind":1,"name":"X-Marker","value":"bWFya2Vy"}
        ]}"#;
    let mut options = RequestOptions {
        route: 2,
        flags: PROXY_CONNECT_HEADERS | PROXY_HTTP2,
        proxy: span(envelope),
        ..options()
    };
    let mut remaining = envelope.len();
    // SAFETY: Every nonempty span is backed by live static data.
    assert!(unsafe { route(&options, &mut remaining)? }.is_some());
    assert_eq!(remaining, 0);
    remaining = envelope.len() - 1;
    // SAFETY: Same live spans, with the shared budget short by one byte.
    let oversized = unsafe { route(&options, &mut remaining) };
    assert_eq!(oversized.err().map(|error| error.kind), Some("input_limit"));
    for (route_code, proxy, kind) in [
        (0, span(envelope), "invalid_connect_headers"),
        (1, EMPTY, "invalid_connect_headers"),
        (2, EMPTY, "invalid_connect_headers"),
        (2, span(b"https://proxy.example"), "invalid_connect_headers"),
        (2, span(b"\xff"), "invalid_connect_headers"),
        (3, span(envelope), "conflicting_proxy_route"),
    ] {
        remaining = operations::MAX_COMMAND;
        options.route = route_code;
        options.proxy = proxy;
        // SAFETY: Each nonempty span is backed by static text or bytes.
        let failure = unsafe { route(&options, &mut remaining) };
        assert_eq!(failure.err().map(|error| error.kind), Some(kind));
    }
    Ok(())
}

#[test]
fn digest_options_reuse_the_credentials_spans_and_text_budget() -> Result<(), Failure> {
    let mut options = RequestOptions {
        route: 2,
        flags: PROXY_CREDENTIALS | PROXY_HTTP2 | PROXY_DIGEST,
        proxy: span(b"https://proxy.example:8443"),
        username: span(b"user"),
        password: span(b"pass"),
        ..options()
    };
    let text = options.proxy.length + options.username.length + options.password.length;
    let mut remaining = text;
    // SAFETY: Every span borrows static, readable storage.
    let sha2 = unsafe { route(&options, &mut remaining)? };
    assert_eq!(remaining, 0);
    options.flags |= PROXY_LEGACY_MD5;
    remaining = text;
    // SAFETY: The same static spans remain valid.
    let legacy = unsafe { route(&options, &mut remaining)? };
    assert!(sha2.is_some());
    assert_ne!(legacy, sha2);
    remaining = text - 1;
    // SAFETY: The undersized budget is checked before reading the last span.
    let error = unsafe { route(&options, &mut remaining) };
    assert_eq!(error.err().map(|error| error.kind), Some("input_limit"));
    Ok(())
}

#[test]
fn decodes_all_protocol_codes_and_direct_route() -> Result<(), Failure> {
    let request = request();
    for (code, expected) in [None, Some("h1"), Some("h2"), Some("h3"), Some("negotiated")]
        .into_iter()
        .enumerate()
    {
        let options = RequestOptions {
            protocol: code as u64,
            route: 1,
            ..options()
        };
        // SAFETY: These descriptors borrow only live static request text.
        let (_, submission) = unsafe { decode(&request, &options)? };
        assert_eq!(submission.selection.protocol, expected);
        assert!(matches!(
            submission.selection.route,
            Some(phantom::Route::Direct)
        ));
    }
    let template = b"https://proxy.example/udp/{target_host}/{target_port}/";
    let mut options = RequestOptions {
        proxy: span(template),
        ..options()
    };
    for (code, protocol) in [(3, "h3"), (4, "h2"), (5, "http/1.1")] {
        options.route = code;
        // SAFETY: The selected spans are live static URL and template bytes.
        let (_, submission) = unsafe { decode(&request, &options)? };
        let selected = format!("{:?}", submission.selection.route);
        assert!(selected.contains("ConnectUdpProxy"));
        assert!(selected.contains(format!("proxy_protocol: {protocol:?}").as_str()));
    }
    options.flags = 8;
    // SAFETY: Both descriptors are live even though the flags conflict.
    let invalid = unsafe { decode(&request, &options) };
    assert_eq!(
        invalid.err().map(|error| error.kind),
        Some("conflicting_proxy_route")
    );
    Ok(())
}

#[test]
fn shares_the_text_bound_and_preserves_callbacks_and_sse() -> Result<(), Failure> {
    let mut proxy = b"https://127.0.0.1:8080".to_vec();
    let mut username = b"user".to_vec();
    let mut password = b"pass".to_vec();
    let mut request = request();
    let bound = operations::MAX_COMMAND
        - proxy.len()
        - username.len()
        - password.len()
        - request.method.length;
    let url = vec![b'a'; bound + 1];
    let options = RequestOptions {
        protocol: 4,
        route: 2,
        flags: PROXY_CREDENTIALS | STREAM_EVENTS | REDIRECT_CALLBACK | 8,
        header_hooks: 256,
        hook_phases: 7,
        sse_line: 123,
        sse_event: 456,
        proxy: span(&proxy),
        username: span(&username),
        password: span(&password),
    };
    request.url = span(&url);
    // SAFETY: The large URL and the selected proxy spans are live owned buffers.
    let rejected = unsafe { decode(&request, &options) };
    assert_eq!(rejected.err().map(|error| error.kind), Some("input_limit"));

    request.url = span(&url[..bound]);
    // SAFETY: Every borrowed span is live through decode and copied there.
    let (command, submission) = unsafe { decode(&request, &options)? };
    proxy.fill(b'!');
    username.fill(b'!');
    password.fill(b'!');
    let Command::Request {
        events: Some(limits),
        ..
    } = command
    else {
        return Err(Failure::new("internal"));
    };
    assert_eq!(limits.line, 123);
    assert_eq!(limits.event, 456);
    assert_eq!(submission.selection.protocol, Some("negotiated"));
    assert!(matches!(
        submission.selection.route,
        Some(phantom::Route::HttpProxy(_))
    ));
    let selected = format!("{:?}", submission.selection.route);
    assert!(selected.contains("127.0.0.1:8080"));
    assert!(selected.contains("proxy_protocol: \"h2\""));
    assert_eq!(submission.hooks, 256);
    assert_eq!(submission.phases, 7);
    assert!(submission.redirects);
    Ok(())
}
