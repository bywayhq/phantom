//! Optional EventSource ABI 1. Inputs are copied before asynchronous admission.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    time::Duration,
};

use phantom::{HttpProtocol, SseHeader};

use super::{
    Field, ProxyAuth, ProxyEnvelope, Reply, Span, Timeout, fields, proxy_texts,
    selected_proxy_route, sse, submitted, text, timeout,
};
use crate::{
    client,
    error::Failure,
    operations::{self, event_source},
    timeouts,
};

#[repr(C)]
struct Header {
    kind: u64,
    field: Field,
}
#[repr(C)]
pub(super) struct Opening {
    client: u64,
    url: Span,
    protocol: u64,
    headers: *const Header,
    header_count: usize,
    headers_present: u64,
    line: u64,
    event: u64,
    flags: u64,
    idle: u64,
    initial_retry: u64,
    min_retry: u64,
    maximum: u64,
    timeouts: [Timeout; 5],
    proxy: Span,
    username: Span,
    password: Span,
}
#[repr(C)]
#[derive(Default)]
struct ResultData {
    event: sse::Event,
    retry_milliseconds: u64,
    reconnects: u64,
    closed: u64,
}

// SAFETY: This pointer-free symbol negotiates the independent optional ABI.
#[unsafe(no_mangle)]
extern "C" fn phantom_go_event_source_version() -> u64 {
    1
}

// SAFETY: All pointers lend aligned readable descriptors and bounded spans for
// this call only. Every nested value is copied before native work is admitted.
pub(super) unsafe fn opening(value: &Opening) -> Result<event_source::Opening, Failure> {
    const PROXY_HTTP2: u64 = 64;
    const PROXY_DIGEST: u64 = 512;
    const PROXY_LEGACY_MD5: u64 = 1024;
    const PROXY_CONNECT_HEADERS: u64 = 2048;
    const PROXY_SPECULATIVE_TLS: u64 = 4096;
    const PROXY_CLIENT_CERTIFICATE: u64 = 8192;
    if value.flags & !16383 != 0
        || value.headers_present > 1
        || value.header_count > 256
        || (value.header_count != 0 && value.headers.is_null())
        || (value.headers_present == 0 && value.header_count != 0)
    {
        return Err(Failure::new("invalid_event_source_options"));
    }
    let protocol = match value.protocol {
        1 => HttpProtocol::Http1,
        2 => HttpProtocol::Http2,
        3 => HttpProtocol::Http3,
        _ => return Err(Failure::new("invalid_event_source_protocol")),
    };
    let connect_udp = client::ConnectUdpTransport::from_code((value.flags >> 7) & 3)?;
    let proxy_http2 = value.flags & PROXY_HTTP2 != 0;
    let envelope = ProxyEnvelope {
        headers: value.flags & PROXY_CONNECT_HEADERS != 0,
        client_certificate: value.flags & PROXY_CLIENT_CERTIFICATE != 0,
    };
    let speculative = value.flags & PROXY_SPECULATIVE_TLS != 0;
    let digest = value.flags & PROXY_DIGEST != 0;
    if connect_udp.is_some() {
        if proxy_http2 || digest || envelope.headers || speculative || envelope.client_certificate {
            return Err(Failure::new("conflicting_proxy_route"));
        }
        if value.flags & 16 == 0 {
            return Err(Failure::new("invalid_event_source_options"));
        }
        if value.proxy.length == 0 {
            return Err(Failure::new("invalid_connect_udp_proxy"));
        }
    }
    if envelope.client_certificate && (value.flags & 16 == 0 || value.proxy.length == 0) {
        return Err(Failure::new("invalid_proxy_client_certificate"));
    }
    if speculative && (value.flags & 16 == 0 || value.proxy.length == 0 || proxy_http2 || digest) {
        return Err(Failure::new("invalid_connect_strategy"));
    }
    if envelope.headers && (value.flags & 16 == 0 || value.proxy.length == 0) {
        return Err(Failure::new("invalid_connect_headers"));
    }
    if proxy_http2 && (value.flags & 16 == 0 || value.proxy.length == 0) {
        return Err(Failure::new("invalid_proxy_protocol"));
    }
    let auth = ProxyAuth::decode(
        value.flags & 32 != 0,
        digest,
        value.flags & PROXY_LEGACY_MD5 != 0,
    )?;
    let mut remaining = operations::MAX_COMMAND;
    // SAFETY: All spans follow the entry point's synchronous readable contract.
    let (url, (proxy, username, password)) = unsafe {
        (
            text(value.url, &mut remaining)?,
            proxy_texts(
                value.proxy,
                value.username,
                value.password,
                &mut remaining,
                connect_udp.is_some(),
                auth,
                envelope,
            )?,
        )
    };
    let headers = if value.headers_present == 1 {
        let values = if value.header_count == 0 {
            &[][..]
        } else {
            // SAFETY: The caller lends header_count aligned Header descriptors.
            unsafe { slice::from_raw_parts(value.headers, value.header_count) }
        };
        let mut headers = Vec::with_capacity(values.len());
        for header in values {
            // SAFETY: The field and nested spans live through this call. fields
            // copies bytes and subtracts them from the shared input allowance.
            let field = unsafe { fields(&header.field, 1, &mut remaining)? }
                .pop()
                .ok_or_else(|| Failure::new("internal"))?;
            headers.push(match header.kind {
                1 => SseHeader::field(field.into_request()),
                2 if field.value.is_empty() && !field.sensitive => {
                    SseHeader::last_event_id(field.name)
                }
                _ => return Err(Failure::new("invalid_event_source_header")),
            });
        }
        Some(headers)
    } else {
        None
    };
    if value.timeouts[3].mode != 0 || value.timeouts[3].nanoseconds != 0 {
        return Err(Failure::new("event_source_read_idle_unsupported"));
    }
    let timeouts = timeouts::Timeouts {
        pool_admission: timeout(value.timeouts[0])?,
        connect: timeout(value.timeouts[1])?,
        response_head: timeout(value.timeouts[2])?,
        read_idle: timeout(value.timeouts[3])?,
        total: timeout(value.timeouts[4])?,
    };
    for (flag, duration) in [
        (1, value.idle),
        (2, value.initial_retry),
        (4, value.min_retry),
        (8, value.maximum),
    ] {
        if value.flags & flag == 0 && duration != 0 {
            return Err(Failure::new("invalid_event_source_options"));
        }
    }
    if (value.flags & 16 == 0 && !proxy.is_empty())
        || (value.flags & 32 == 0 && (!username.is_empty() || !password.is_empty()))
        || (value.flags & 32 != 0 && (value.flags & 16 == 0 || proxy.is_empty()))
    {
        return Err(Failure::new("invalid_proxy_credentials"));
    }
    let route = if value.flags & 16 != 0 {
        Some(selected_proxy_route(
            (!proxy.is_empty()).then_some(proxy.as_str()),
            client::ProxyProtocol::from_http2_flag(proxy_http2),
            auth.credentials(username, password),
            connect_udp,
            envelope,
            client::ConnectStrategy::from_speculative_flag(speculative),
        )?)
    } else {
        None
    };
    Ok(event_source::Opening {
        client: value.client,
        url,
        protocol,
        headers,
        limits: operations::sse::Limits {
            line: usize::try_from(value.line).map_err(|_| Failure::new("invalid_sse_limits"))?,
            event: usize::try_from(value.event).map_err(|_| Failure::new("invalid_sse_limits"))?,
        },
        idle: (value.flags & 1 != 0).then(|| Duration::from_nanos(value.idle)),
        initial_retry: (value.flags & 2 != 0).then(|| Duration::from_nanos(value.initial_retry)),
        min_retry: (value.flags & 4 != 0).then(|| Duration::from_nanos(value.min_retry)),
        maximum: if value.flags & 8 != 0 {
            Some(
                usize::try_from(value.maximum)
                    .map_err(|_| Failure::new("invalid_event_source_options"))?,
            )
        } else {
            None
        },
        timeouts,
        route,
        redirect_policy: None,
        redirect_callback: false,
    })
}

// SAFETY: Opening borrows all nested input and reply lends one aligned writable
// result. No foreign pointer survives this synchronous decode and submission.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_event_source_open(value: *const Opening, reply: *mut Reply) -> u64 {
    if value.is_null() || reply.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: The caller lends one aligned Opening and its nested input.
        let opening = unsafe { opening(&*value)? };
        event_source::open(opening)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller lends one aligned writable reply for this call.
    unsafe {
        ptr::write(reply, submitted(result));
    }
    1
}

// SAFETY: Scalar verbs select next, close or cancel-next. Reply lends one
// aligned writable descriptor. All resulting work owns its Rust inputs.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_event_source_operation(
    verb: u64,
    handle: u64,
    reply: *mut Reply,
) -> u64 {
    if reply.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| match verb {
        1 => event_source::next(handle),
        2 => event_source::close(handle),
        3 => event_source::cancel_next(handle),
        _ => Err(Failure::new("invalid_command")),
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: One aligned writable reply is borrowed for the entire call.
    unsafe {
        ptr::write(reply, submitted(result));
    }
    1
}

// SAFETY: Result and disjoint output storage are aligned and writable for this
// call. Zero capacity probes; the operation retains payload ownership until ack.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_event_source_result(
    operation: u64,
    value: *mut ResultData,
    output: *mut u8,
    capacity: usize,
) -> u64 {
    if value.is_null()
        || (output.is_null() && capacity != 0)
        || capacity > operations::sse::MAX_RESULT
    {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let result = event_source::result(operation)?;
        // SAFETY: Capacity/nulls checked above; caller guarantees writable output.
        let event = unsafe { sse::project(&result.read, output, capacity)? };
        Ok::<_, Failure>(ResultData {
            event,
            retry_milliseconds: result.state.retry_milliseconds,
            reconnects: result.state.reconnects,
            closed: u64::from(result.state.closed),
        })
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    let result = result.unwrap_or_else(|error| ResultData {
        event: sse::Event::from_failure(error),
        ..ResultData::default()
    });
    // SAFETY: The caller lends one aligned writable result descriptor.
    unsafe {
        ptr::write(value, result);
    }
    1
}
#[cfg(test)]
mod tests {
    use super::*;

    fn wire(url: &[u8]) -> Opening {
        let empty = Span {
            pointer: ptr::null(),
            length: 0,
        };
        Opening {
            client: 1,
            url: Span {
                pointer: url.as_ptr(),
                length: url.len(),
            },
            protocol: 2,
            headers: ptr::null(),
            header_count: 0,
            headers_present: 0,
            line: 65536,
            event: 1048576,
            flags: 0,
            idle: 0,
            initial_retry: 0,
            min_retry: 0,
            maximum: 0,
            timeouts: [Timeout {
                mode: 0,
                nanoseconds: 0,
            }; 5],
            proxy: empty,
            username: empty,
            password: empty,
        }
    }

    #[test]
    fn source_copies_ordered_fields_and_preserves_the_id_slot() -> Result<(), Failure> {
        let mut url = b"https://example.test/events".to_vec();
        let mut secret = [255, 0, 1];
        let headers = [
            Header {
                kind: 1,
                field: Field {
                    name: Span {
                        pointer: b"x-token".as_ptr(),
                        length: 7,
                    },
                    value: Span {
                        pointer: secret.as_ptr(),
                        length: secret.len(),
                    },
                    sensitive: 1,
                },
            },
            Header {
                kind: 2,
                field: Field {
                    name: Span {
                        pointer: b"last-event-id".as_ptr(),
                        length: 13,
                    },
                    value: Span {
                        pointer: ptr::null(),
                        length: 0,
                    },
                    sensitive: 0,
                },
            },
        ];
        let mut value = wire(&url);
        value.headers = headers.as_ptr();
        value.header_count = headers.len();
        value.headers_present = 1;
        // SAFETY: All descriptors and nested storage are valid through decode.
        let owned = unsafe { opening(&value)? };
        url.fill(b'x');
        secret.fill(0);
        assert_eq!(owned.url, "https://example.test/events");
        let fields = owned
            .headers
            .ok_or_else(|| Failure::new("test_missing_headers"))?;
        assert!(
            matches!(&fields[0],SseHeader::Field(header) if header.name()=="x-token" && header.value()==[255,0,1] && header.is_sensitive())
        );
        assert!(
            matches!(&fields[1],SseHeader::LastEventId { name } if name.as_ref()=="last-event-id")
        );
        Ok(())
    }

    #[test]
    fn source_connect_udp_route_uses_the_selected_transport() -> Result<(), Failure> {
        let mut value = wire(b"https://example.test/events");
        value.protocol = 3;
        let template = b"https://proxy.example/udp/{target_host}/{target_port}/";
        value.proxy = Span {
            pointer: template.as_ptr(),
            length: template.len(),
        };
        for (code, protocol) in [(1, "h3"), (2, "h2"), (3, "http/1.1")] {
            value.flags = 16 | (code << 7);
            // SAFETY: The opening and all active spans are live for this copy.
            let opening = unsafe { opening(&value)? };
            assert!(matches!(opening.route, Some(phantom::Route::ConnectUdp(_))));
            assert!(
                format!("{:?}", opening.route)
                    .contains(format!("proxy_protocol: {protocol:?}").as_str())
            );
        }
        value.flags = 16 | 64 | (1 << 7);
        // SAFETY: All spans are live although the route selection conflicts.
        let invalid = unsafe { opening(&value) };
        assert_eq!(
            invalid.err().map(|error| error.kind),
            Some("conflicting_proxy_route")
        );
        Ok(())
    }

    #[test]
    fn source_proxy_http2_flag_requires_an_explicit_https_route() -> Result<(), Failure> {
        if size_of::<usize>() == 8 {
            assert_eq!(size_of::<Opening>(), 240);
            assert_eq!(align_of::<Opening>(), 8);
            assert_eq!(std::mem::offset_of!(Opening, flags), 72);
        }
        let mut value = wire(b"https://example.test/events");
        value.flags = 64;
        // SAFETY: The full opening and all nonempty spans are live and readable.
        let result = unsafe { opening(&value) };
        assert_eq!(
            result.err().map(|error| error.kind),
            Some("invalid_proxy_protocol")
        );
        value.flags = 16 | 64;
        // SAFETY: Empty spans are valid for this call and the descriptor is live.
        let result = unsafe { opening(&value) };
        assert_eq!(
            result.err().map(|error| error.kind),
            Some("invalid_proxy_protocol")
        );

        let proxy = b"https://proxy.example:8443";
        value.proxy = Span {
            pointer: proxy.as_ptr(),
            length: proxy.len(),
        };
        // SAFETY: The proxy URI is live through decode and copied before return.
        let selected = unsafe { opening(&value)? }.route;
        value.flags = 16;
        // SAFETY: The same descriptor's spans are valid for this separate call.
        let default = unsafe { opening(&value)? }.route;
        assert!(selected.is_some());
        assert_ne!(selected, default);
        Ok(())
    }

    #[test]
    fn source_proxy_certificate_uses_its_own_flag_and_requires_an_explicit_route() {
        let mut value = wire(b"https://example.test/events");
        let proxy = br#"{"proxy":"https://proxy.example","proxy_client_certificate":0}"#;
        value.proxy = Span {
            pointer: proxy.as_ptr(),
            length: proxy.len(),
        };
        for (flags, kind) in [
            (8192, "invalid_proxy_client_certificate"),
            (16 | 8192, "client_certificate_closed"),
            (16 | (1 << 7) | 8192, "conflicting_proxy_route"),
        ] {
            value.flags = flags;
            // SAFETY: The opening and both static text spans remain live through the call.
            let error = unsafe { opening(&value) }.err();
            assert_eq!(error.map(|error| error.kind), Some(kind));
        }
    }

    #[test]
    fn source_speculative_connect_requires_explicit_proxy_override() -> Result<(), Failure> {
        let mut value = wire(b"https://example.test/events");
        let proxy = b"http://proxy.example";
        value.proxy = Span {
            pointer: proxy.as_ptr(),
            length: proxy.len(),
        };
        value.flags = 16;
        // SAFETY: All spans are static and the opening lives through the call.
        let sequential = unsafe { opening(&value)? }.route;
        value.flags |= 4096;
        // SAFETY: The same opening and spans remain readable in this call.
        let speculative = unsafe { opening(&value)? }.route;
        assert!(speculative.is_some());
        assert_ne!(speculative, sequential);
        value.flags = 4096;
        // SAFETY: The opening and spans remain live while validating flags.
        let error = unsafe { opening(&value) }.err();
        assert_eq!(
            error.map(|error| error.kind),
            Some("invalid_connect_strategy")
        );
        Ok(())
    }

    #[test]
    fn source_connect_headers_flags_still_require_the_route_presence_bit() -> Result<(), Failure> {
        let mut value = wire(b"https://example.test/events");
        let envelope =
            br#"{"proxy":"https://proxy.example","connect_headers":[{"kind":2,"name":"Host"}]}"#;
        value.proxy = Span {
            pointer: envelope.as_ptr(),
            length: envelope.len(),
        };
        value.flags = 16 | 2048;
        // SAFETY: URL and envelope are static and the opening lives for the call.
        assert!(unsafe { opening(&value)? }.route.is_some());
        for (flags, kind) in [
            (2048, "invalid_connect_headers"),
            (16 | (1 << 7) | 2048, "conflicting_proxy_route"),
        ] {
            value.flags = flags;
            // SAFETY: The same descriptor and all referenced text are still live.
            let failure = unsafe { opening(&value) };
            assert_eq!(failure.err().map(|error| error.kind), Some(kind));
        }
        Ok(())
    }

    #[test]
    fn source_digest_uses_existing_credential_presence_and_rejects_connect_udp()
    -> Result<(), Failure> {
        let span = |bytes: &'static [u8]| Span {
            pointer: bytes.as_ptr(),
            length: bytes.len(),
        };
        let mut value = wire(b"https://example.test/events");
        value.proxy = span(b"https://proxy.example:8443");
        value.username = span(b"user");
        value.password = span(b"pass");
        value.flags = 16 | 32 | 64 | 512;
        // SAFETY: All route and URL spans point to live static text.
        let sha2 = unsafe { opening(&value)? }.route;
        value.flags |= 1024;
        // SAFETY: All spans still point to live static text for this call.
        let legacy = unsafe { opening(&value)? }.route;
        assert!(sha2.is_some());
        assert_ne!(legacy, sha2);
        for (flags, kind) in [
            (16 | 512, "invalid_proxy_credentials"),
            (16 | 32 | 1024, "invalid_proxy_credentials"),
            (16 | 32 | 512 | (1 << 7), "conflicting_proxy_route"),
            (16 | (1 << 14), "invalid_event_source_options"),
        ] {
            value.flags = flags;
            // SAFETY: The call borrows the same live descriptor and static text.
            let error = unsafe { opening(&value) };
            assert_eq!(error.err().map(|error| error.kind), Some(kind));
        }
        Ok(())
    }

    #[test]
    fn foreign_invalid_arrays_and_ignored_read_idle_are_rejected() {
        let mut value = wire(b"https://example.test/events");
        value.headers_present = 1;
        value.header_count = 1;
        // SAFETY: The null nonempty array is rejected before dereferencing it.
        let invalid = unsafe { opening(&value) }.err().map(|error| error.kind);
        assert_eq!(invalid, Some("invalid_event_source_options"));
        value.header_count = 0;
        value.timeouts[3].mode = 1;
        // SAFETY: All spans are valid and empty arrays are never dereferenced.
        let invalid = unsafe { opening(&value) }.err().map(|error| error.kind);
        assert_eq!(invalid, Some("event_source_read_idle_unsupported"));
    }
}
