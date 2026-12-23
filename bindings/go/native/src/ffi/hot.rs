//! Typed request/completion ABI. All borrowed input is copied before admission.
//! Output spans address the caller's byte arena, never Rust or Go object storage.

use super::{input, output};
use crate::{
    client::{
        self, ConnectStrategy, ConnectUdpTransport, Header, HttpProxyOptions, ProxyCredentials,
        ProxyProtocol, RouteCredentials,
    },
    client_certificate::ProxyCertificateId,
    connect_headers::ConnectHeaders,
    error::Failure,
    operations::{self, Command, Completed},
    policy, retry, timeouts,
};
use serde::{Deserialize, Deserializer};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

mod caller_dns;
mod event_source;
mod event_source_header;
mod event_source_redirect;
mod header_hook;
mod logical_hook;
mod redirect_hook;
mod request_options;
mod sse;
mod state_transfer;
mod tcp_connector;
mod websocket;

#[repr(C)]
#[derive(Clone, Copy)]
struct Span {
    pointer: *const u8,
    length: usize,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Field {
    name: Span,
    value: Span,
    sensitive: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Timeout {
    mode: u64,
    nanoseconds: u64,
}
#[repr(C)]
struct Retry {
    flags: u64,
    connection_maximum: u64,
    connection_delay: u64,
    connection_maximum_delay: u64,
    statuses: *const u16,
    status_count: usize,
    status_maximum: u64,
    status_delay: u64,
    status_maximum_delay: u64,
    retry_after: u64,
    unprocessed: u64,
    maximum: u64,
}
#[repr(C)]
struct Request {
    client: u64,
    method: Span,
    url: Span,
    headers: *const Field,
    header_count: usize,
    trailers: *const Field,
    trailer_count: usize,
    flags: u64,
    expect_continue: u64,
    budget: u64,
    transfer: u64,
    diagnostics: u64,
    prepared_body: u64,
    upload: u64,
    timeouts: [Timeout; 5],
    decoded_maximum: u64,
    redirect_maximum: u64,
    credential_headers: *const Span,
    credential_header_count: usize,
    redirect_history: u64,
    retry: *const Retry,
}
#[repr(C)]
struct Error {
    kind: [u8; 64],
    protocol: [u8; 64],
    timeout_phase: [u8; 64],
}
impl Default for Error {
    fn default() -> Self {
        Self {
            kind: [0; 64],
            protocol: [0; 64],
            timeout_phase: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct Reply {
    operation: u64,
    error: Error,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Slice {
    offset: u64,
    length: u64,
}
#[repr(C)]
#[derive(Default)]
struct OutputField {
    name: Slice,
    value: Slice,
    sensitive: u64,
}
#[repr(C)]
#[derive(Default)]
struct Hop {
    from: Slice,
    to: Slice,
    method: Slice,
    next_method: Slice,
    status: u64,
}
#[repr(C)]
#[derive(Default)]
struct Event {
    operation: u64,
    kind: u64,
    body: u64,
    status: u64,
    protocol: u64,
    redirects: u64,
    setup_retries: u64,
    history_present: u64,
    history_omitted: u64,
    part: u64,
    trailer_state: u64,
    field_count: u64,
    hop_count: u64,
    coding_count: u64,
    arena_length: u64,
    data_length: u64,
    effective_url: Slice,
    error: Error,
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        fn copy(destination: &mut [u8; 64], source: &str) {
            let count = source.len().min(destination.len() - 1);
            destination[..count].copy_from_slice(&source.as_bytes()[..count]);
        }
        let mut result = Self::default();
        copy(&mut result.kind, error.kind);
        copy(&mut result.protocol, error.protocol.unwrap_or_default());
        copy(
            &mut result.timeout_phase,
            error.timeout_phase.unwrap_or_default(),
        );
        result
    }
}

unsafe fn bytes<'a>(value: Span, maximum: usize) -> Result<&'a [u8], Failure> {
    if value.length > maximum || (value.pointer.is_null() && value.length != 0) {
        return Err(Failure::new("input_limit"));
    }
    // SAFETY: The caller lends readable storage for the call; bounds/nulls checked.
    Ok(unsafe { input(value.pointer, value.length) })
}
unsafe fn text(value: Span, remaining: &mut usize) -> Result<String, Failure> {
    // SAFETY: The caller provides the bounded readable span.
    unsafe { text_or_error(value, remaining, "invalid_command") }
}

unsafe fn text_or_error(
    value: Span,
    remaining: &mut usize,
    kind: &'static str,
) -> Result<String, Failure> {
    // SAFETY: The entry point's borrowed storage contract is checked by bytes.
    let bytes = unsafe { bytes(value, *remaining)? };
    *remaining -= bytes.len();
    String::from_utf8(bytes.to_vec()).map_err(|_| Failure::new(kind))
}

unsafe fn proxy_texts(
    proxy: Span,
    username: Span,
    password: Span,
    remaining: &mut usize,
    connect_udp: bool,
    auth: ProxyAuth,
    envelope: ProxyEnvelope,
) -> Result<(String, String, String), Failure> {
    let proxy_kind = if connect_udp {
        "invalid_connect_udp_proxy"
    } else if envelope.client_certificate {
        "invalid_proxy_client_certificate"
    } else if envelope.headers {
        "invalid_connect_headers"
    } else {
        "invalid_command"
    };
    let credential_kind = if connect_udp || auth.is_digest() {
        "invalid_proxy_credentials"
    } else {
        "invalid_command"
    };
    // SAFETY: All route spans are borrowed through the call and share its bound.
    unsafe {
        Ok((
            text_or_error(proxy, remaining, proxy_kind)?,
            text_or_error(username, remaining, credential_kind)?,
            text_or_error(password, remaining, credential_kind)?,
        ))
    }
}

#[derive(Clone, Copy)]
struct ProxyEnvelope {
    headers: bool,
    client_certificate: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodedProxyRoute {
    proxy: String,
    #[serde(default, deserialize_with = "present")]
    connect_headers: Option<ConnectHeaders>,
    #[serde(default, deserialize_with = "present")]
    proxy_client_certificate: Option<ProxyCertificateId>,
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    // A present JSON null is invalid content, distinct from an omitted field.
    T::deserialize(deserializer).map(Some)
}

impl ProxyEnvelope {
    fn decode(self, text: &str) -> Result<EncodedProxyRoute, Failure> {
        let kind = if self.client_certificate {
            "invalid_proxy_client_certificate"
        } else {
            "invalid_connect_headers"
        };
        let decoded: EncodedProxyRoute =
            serde_json::from_str(text).map_err(|_| Failure::new(kind))?;
        if decoded.proxy_client_certificate.is_some() != self.client_certificate {
            return Err(Failure::new("invalid_proxy_client_certificate"));
        }
        if decoded.connect_headers.is_some() != self.headers {
            return Err(Failure::new("invalid_connect_headers"));
        }
        Ok(decoded)
    }
}

fn selected_proxy_route(
    proxy: Option<&str>,
    protocol: ProxyProtocol,
    credentials: Option<RouteCredentials>,
    connect_udp: Option<ConnectUdpTransport>,
    envelope: ProxyEnvelope,
    connect_strategy: ConnectStrategy,
) -> Result<phantom::Route, Failure> {
    if envelope.headers || envelope.client_certificate {
        let encoded = envelope.decode(proxy.unwrap_or_default())?;
        return client::selected_route(
            Some(&encoded.proxy),
            protocol,
            credentials,
            connect_udp,
            HttpProxyOptions {
                headers: encoded.connect_headers,
                strategy: connect_strategy,
                client_certificate: encoded.proxy_client_certificate,
            },
        );
    }
    client::selected_route(
        proxy,
        protocol,
        credentials,
        connect_udp,
        HttpProxyOptions {
            strategy: connect_strategy,
            ..HttpProxyOptions::default()
        },
    )
}

#[derive(Clone, Copy)]
enum ProxyAuth {
    None,
    Basic,
    Digest { allow_legacy_md5: bool },
}

impl ProxyAuth {
    fn decode(present: bool, digest: bool, legacy_md5: bool) -> Result<Self, Failure> {
        match (present, digest, legacy_md5) {
            (true, true, allow_legacy_md5) => Ok(Self::Digest { allow_legacy_md5 }),
            (true, false, false) => Ok(Self::Basic),
            (false, false, false) => Ok(Self::None),
            _ => Err(Failure::new("invalid_proxy_credentials")),
        }
    }

    fn is_digest(self) -> bool {
        matches!(self, Self::Digest { .. })
    }

    fn credentials(self, username: String, password: String) -> Option<RouteCredentials> {
        match self {
            Self::None => None,
            Self::Basic => Some(RouteCredentials::Basic(ProxyCredentials::new(
                username, password,
            ))),
            Self::Digest { allow_legacy_md5 } => Some(RouteCredentials::digest(
                username,
                password,
                allow_legacy_md5,
            )),
        }
    }
}

// WebSocket overrides and ticket routes share this flag word and span layout.
unsafe fn proxy_route_with_flags(
    proxy: Span,
    username: Span,
    password: Span,
    flags: u64,
    remaining: &mut usize,
) -> Result<phantom::Route, Failure> {
    const DIGEST: u64 = 16;
    const LEGACY_MD5: u64 = 32;
    const CONNECT_HEADERS: u64 = 64;
    const SPECULATIVE_TLS: u64 = 128;
    const CLIENT_CERTIFICATE: u64 = 256;
    if flags & !511 != 0 {
        return Err(Failure::new("invalid_proxy_credentials"));
    }
    let connect_udp = ConnectUdpTransport::from_code((flags >> 2) & 3)?;
    let proxy_http2 = flags & 2 != 0;
    let envelope = ProxyEnvelope {
        headers: flags & CONNECT_HEADERS != 0,
        client_certificate: flags & CLIENT_CERTIFICATE != 0,
    };
    let speculative = flags & SPECULATIVE_TLS != 0;
    let digest = flags & DIGEST != 0;
    if connect_udp.is_some()
        && (proxy_http2 || digest || envelope.headers || speculative || envelope.client_certificate)
    {
        return Err(Failure::new("conflicting_proxy_route"));
    }
    if connect_udp.is_some() && proxy.length == 0 {
        return Err(Failure::new("invalid_connect_udp_proxy"));
    }
    if envelope.client_certificate && proxy.length == 0 {
        return Err(Failure::new("invalid_proxy_client_certificate"));
    }
    if speculative && (proxy.length == 0 || proxy_http2 || digest) {
        return Err(Failure::new("invalid_connect_strategy"));
    }
    if envelope.headers && proxy.length == 0 {
        return Err(Failure::new("invalid_connect_headers"));
    }
    if proxy_http2 && proxy.length == 0 {
        return Err(Failure::new("invalid_proxy_protocol"));
    }
    let has_credentials = flags & 1 != 0;
    let auth = ProxyAuth::decode(has_credentials, digest, flags & LEGACY_MD5 != 0)?;
    // SAFETY: All spans live through this call and share one owned copy bound.
    let (proxy, username, password) = unsafe {
        proxy_texts(
            proxy,
            username,
            password,
            remaining,
            connect_udp.is_some(),
            auth,
            envelope,
        )?
    };
    if !has_credentials && (!username.is_empty() || !password.is_empty()) {
        return Err(Failure::new("invalid_proxy_credentials"));
    }
    selected_proxy_route(
        (!proxy.is_empty()).then_some(proxy.as_str()),
        ProxyProtocol::from_http2_flag(proxy_http2),
        auth.credentials(username, password),
        connect_udp,
        envelope,
        ConnectStrategy::from_speculative_flag(speculative),
    )
}

unsafe fn fields(
    pointer: *const Field,
    count: usize,
    remaining: &mut usize,
) -> Result<Vec<Header>, Failure> {
    if count > 256 || (pointer.is_null() && count != 0) {
        return Err(Failure::new("input_limit"));
    }
    let values = if count == 0 {
        &[]
    } else {
        // SAFETY: The caller supplies count aligned Field values for this call.
        unsafe { slice::from_raw_parts(pointer, count) }
    };
    values
        .iter()
        .map(|field| {
            if field.sensitive > 1 {
                return Err(Failure::new("invalid_command"));
            }
            // SAFETY: Nested spans follow the same call-scoped input contract.
            let name = unsafe { text(field.name, remaining)? };
            // SAFETY: Nested spans follow the same call-scoped input contract.
            let value = unsafe { bytes(field.value, *remaining)? }.to_vec();
            *remaining -= value.len();
            Ok(Header {
                name,
                value,
                sensitive: field.sensitive != 0,
            })
        })
        .collect()
}
fn timeout(value: Timeout) -> Result<timeouts::Timeout, Failure> {
    match value.mode {
        0 if value.nanoseconds == 0 => Ok(timeouts::Timeout::Inherit {}),
        1 if value.nanoseconds == 0 => Ok(timeouts::Timeout::Disabled {}),
        2 => Ok(timeouts::Timeout::Limit {
            nanoseconds: value.nanoseconds,
        }),
        _ => Err(Failure::new("invalid_timeout")),
    }
}
unsafe fn retries(pointer: *const Retry) -> Result<Option<retry::RetryPolicy>, Failure> {
    if pointer.is_null() {
        return Ok(None);
    }
    // SAFETY: Non-null input points to one aligned call-scoped Retry value.
    let value = unsafe { &*pointer };
    let flags = value.flags;
    if flags & !2047 != 0
        || value.status_count > 7
        || (value.statuses.is_null() && value.status_count != 0)
    {
        return Err(Failure::new("invalid_retry_policy"));
    }
    let statuses = if value.status_count == 0 {
        Vec::new()
    } else {
        // SAFETY: The caller lends the bounded statuses array during this call.
        unsafe { slice::from_raw_parts(value.statuses, value.status_count) }.to_vec()
    };
    Ok(Some(retry::RetryPolicy {
        connection: (flags & 1 != 0).then_some(retry::ConnectionRetry {
            maximum: value.connection_maximum,
            delay_ns: value.connection_delay,
            maximum_delay_ns: (flags & 2 != 0).then_some(value.connection_maximum_delay),
            full_jitter: flags & 4 != 0,
        }),
        status: (flags & 8 != 0).then_some(retry::StatusRetry {
            statuses,
            maximum: value.status_maximum,
            delay_ns: value.status_delay,
            maximum_delay_ns: (flags & 16 != 0).then_some(value.status_maximum_delay),
            full_jitter: flags & 32 != 0,
            retry_after_limit_ns: (flags & 64 != 0).then_some(value.retry_after),
        }),
        reused_connection_replay: flags & 128 != 0,
        unprocessed_replays: (flags & 256 != 0).then_some(value.unprocessed),
        maximum_retries: (flags & 512 != 0).then_some(value.maximum),
        http2_fallback: flags & 1024 != 0,
    }))
}
unsafe fn request(value: &Request) -> Result<Command, Failure> {
    let mut remaining = operations::MAX_COMMAND;
    // SAFETY: The caller lends every nested span for this call.
    unsafe { request_with_budget(value, &mut remaining) }
}

unsafe fn request_with_budget(value: &Request, remaining: &mut usize) -> Result<Command, Failure> {
    if value.flags & !511 != 0
        || value.trailer_count > 256
        || value.header_count > 256 - value.trailer_count
        || value.credential_header_count > 256
        || (value.credential_headers.is_null() && value.credential_header_count != 0)
    {
        return Err(Failure::new("input_limit"));
    }
    let context = policy::RequestContext::from_code((value.flags >> 5) & 15)?;
    // SAFETY: Every nested span is lent only for this call; helpers copy it.
    let (method, url, headers, trailers) = unsafe {
        (
            text(value.method, remaining)?,
            text(value.url, remaining)?,
            fields(value.headers, value.header_count, remaining)?,
            fields(value.trailers, value.trailer_count, remaining)?,
        )
    };
    let credentials = if value.credential_header_count == 0 {
        &[]
    } else {
        // SAFETY: The caller supplies the bounded aligned span array for the call.
        unsafe { slice::from_raw_parts(value.credential_headers, value.credential_header_count) }
    };
    let credential_headers = credentials
        .iter()
        .map(|span| {
            // SAFETY: text validates/copies this call-scoped nested span.
            unsafe { text(*span, remaining) }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Command::Request {
        client: value.client,
        method,
        url,
        context,
        headers,
        trailers,
        expect_continue_nanoseconds: (value.flags & 2 != 0).then_some(value.expect_continue),
        budget: (value.budget != 0).then_some(value.budget),
        transfer: (value.transfer != 0).then_some(value.transfer),
        diagnostics: (value.diagnostics != 0).then_some(value.diagnostics),
        timeouts: timeouts::Timeouts {
            pool_admission: timeout(value.timeouts[0])?,
            connect: timeout(value.timeouts[1])?,
            response_head: timeout(value.timeouts[2])?,
            read_idle: timeout(value.timeouts[3])?,
            total: timeout(value.timeouts[4])?,
        },
        content_decoding: if value.flags & 4 != 0 {
            policy::ContentDecoding::Advertised {
                maximum_decoded_bytes: value.decoded_maximum,
            }
        } else {
            policy::ContentDecoding::None {}
        },
        redirect_policy: (value.flags & 8 != 0).then_some(policy::RedirectPolicy {
            maximum_hops: value.redirect_maximum,
            credential_headers,
        }),
        redirect_history_limit: (value.flags & 16 != 0).then_some(value.redirect_history),
        // SAFETY: Optional retry input is copied before returning from this call.
        retry_policy: unsafe { retries(value.retry)? },
        events: None,
        has_body: value.flags & 1 != 0,
        prepared_body: (value.prepared_body != 0).then_some(value.prepared_body),
        upload: (value.upload != 0).then_some(value.upload),
    })
}
fn submitted(result: Result<operations::Execution, Failure>) -> Reply {
    match result {
        Ok(operations::Execution::Operation(operation)) => Reply {
            operation,
            error: Error::default(),
        },
        Ok(operations::Execution::Complete) => Reply::default(),
        Ok(operations::Execution::Json(_)) => Reply {
            operation: 0,
            error: Failure::new("internal").into(),
        },
        Err(error) => Reply {
            operation: 0,
            error: error.into(),
        },
    }
}

// SAFETY: The caller lends a valid aligned request, bounded body and writable
// reply. Nested request storage is copied before asynchronous work is admitted.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_request(
    value: *const Request,
    body: *const u8,
    length: usize,
    reply: *mut Reply,
) -> u64 {
    if value.is_null() || reply.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: The caller lends one aligned Request for this call.
        let command = unsafe { request(&*value)? };
        // SAFETY: bytes validates null/length and the caller's readable storage.
        let body = unsafe {
            bytes(
                Span {
                    pointer: body,
                    length,
                },
                operations::MAX_UPLOAD,
            )?
        };
        operations::execute(command, body)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller lends one writable aligned Reply and no pointer escapes.
    unsafe {
        ptr::write(reply, submitted(result));
    }
    1
}

// Operation 9 can return a larger block and attach data to a terminal event.
#[unsafe(no_mangle)]
extern "C" fn phantom_go_buffered_read_capacity() -> u64 {
    operations::MAX_BUFFERED_READ as u64
}

fn operation(kind: u64, id: u64, argument: u64) -> Result<Command, Failure> {
    Ok(match kind {
        1 | 9 => Command::Read {
            body: id,
            buffered: kind == 9,
            maximum: usize::try_from(argument).map_err(|_| Failure::new("chunk_size"))?,
        },
        2 if argument <= 2 => Command::WriteUpload {
            upload: id,
            end: (argument != 0).then_some(argument == 2),
        },
        3 => Command::WaitUpload { upload: id },
        4 => Command::WaitUploadPart { upload: id },
        5 => Command::Cancel { operation: id },
        6 => Command::Ack { operation: id },
        7 => Command::CloseBody { body: id },
        8 => Command::CloseUpload { upload: id },
        _ => return Err(Failure::new("invalid_command")),
    })
}

// SAFETY: Data is borrowed only for this call; reply is one writable aligned
// value. Only owned commands/bytes reach the runtime and its tasks.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_operation(
    kind: u64,
    id: u64,
    argument: u64,
    data: *const u8,
    length: usize,
    reply: *mut Reply,
) -> u64 {
    if reply.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let command = operation(kind, id, argument)?;
        // SAFETY: bytes validates null/length under the call-scoped contract.
        let data = unsafe {
            bytes(
                Span {
                    pointer: data,
                    length,
                },
                operations::MAX_UPLOAD,
            )?
        };
        operations::execute(command, data)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller supplies one aligned writable Reply.
    unsafe {
        ptr::write(reply, submitted(result));
    }
    1
}

struct Arena<'a> {
    bytes: &'a mut [u8],
    used: usize,
}
impl Arena<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<Slice, Failure> {
        let end = self
            .used
            .checked_add(bytes.len())
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| Failure::new("metadata_limit"))?;
        self.bytes[self.used..end].copy_from_slice(bytes);
        let span = Slice {
            offset: self.used as u64,
            length: bytes.len() as u64,
        };
        self.used = end;
        Ok(span)
    }
    fn fields(&mut self, input: &[Header], output: &mut [OutputField]) -> Result<u64, Failure> {
        if input.len() > output.len() {
            return Err(Failure::new("metadata_limit"));
        }
        for (source, target) in input.iter().zip(output) {
            *target = OutputField {
                name: self.put(source.name.as_bytes())?,
                value: self.put(&source.value)?,
                sensitive: u64::from(source.sensitive),
            };
        }
        Ok(input.len() as u64)
    }
}

// SAFETY: All output buffers are caller-owned, aligned, writable and mutually
// nonoverlapping for the whole blocking call. No pointer is retained afterward.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_wait_event(
    event: *mut Event,
    fields: *mut OutputField,
    field_capacity: usize,
    hops: *mut Hop,
    hop_capacity: usize,
    arena: *mut u8,
    arena_capacity: usize,
    data: *mut u8,
    data_capacity: usize,
) -> u64 {
    if event.is_null()
        || fields.is_null()
        || hops.is_null()
        || arena.is_null()
        || data.is_null()
        || field_capacity != operations::MAX_METADATA / size_of::<OutputField>()
        || hop_capacity != operations::MAX_METADATA / size_of::<Hop>()
        || arena_capacity != operations::MAX_METADATA
        || !matches!(
            data_capacity,
            operations::MAX_CHUNK | operations::MAX_BUFFERED_READ
        )
    {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let completion = operations::wait()?;
        let data_length = completion.data.len();
        let mut result = Event {
            operation: completion.operation,
            data_length: data_length as u64,
            ..Event::default()
        };
        // SAFETY: Capacities/nulls checked above; caller guarantees writable arrays.
        let (fields, hops, bytes) = unsafe {
            (
                slice::from_raw_parts_mut(fields, field_capacity),
                slice::from_raw_parts_mut(hops, hop_capacity),
                slice::from_raw_parts_mut(arena, arena_capacity),
            )
        };
        let mut arena = Arena { bytes, used: 0 };
        let projection = (|| {
            if data_length > data_capacity {
                return Err(Failure::new("chunk_size"));
            }
            match completion.result {
                Err(error) => result.error = error.into(),
                Ok(Completed::Complete) => result.kind = 1,
                Ok(Completed::Data) => result.kind = 2,
                Ok(Completed::End(trailers)) => {
                    result.kind = 3;
                    result.trailer_state = match trailers.state {
                        "complete" => 1,
                        "unavailable" => 2,
                        _ => return Err(Failure::new("unsupported_response_trailers")),
                    };
                    result.field_count = arena.fields(&trailers.headers, fields)?;
                }
                Ok(Completed::Part(part)) => {
                    result.kind = 4;
                    result.part = part as u64;
                }
                Ok(Completed::HeaderHook(ticket)) => {
                    result.kind = 6;
                    result.part = ticket;
                }
                Ok(Completed::RedirectHook(ticket)) => {
                    result.kind = 7;
                    result.part = ticket;
                }
                Ok(Completed::LogicalHook(ticket)) => {
                    result.kind = 8;
                    result.part = ticket;
                }
                Ok(Completed::DnsWake) => result.kind = 9,
                Ok(Completed::TcpWake) => result.kind = 10,
                Ok(Completed::Head(head)) => {
                    result.kind = 5;
                    result.body = head.body;
                    result.status = u64::from(head.status);
                    result.protocol = match head.protocol {
                        "h1" => 1,
                        "h2" => 2,
                        "h3" => 3,
                        _ => return Err(Failure::new("native_abi")),
                    };
                    result.effective_url = arena.put(head.effective_url.as_bytes())?;
                    result.redirects = head.redirects_followed as u64;
                    result.setup_retries = head.connection_setup_retries as u64;
                    result.field_count = arena.fields(&head.headers, fields)?;
                    if head.decoded_content_codings.len() > fields.len() - head.headers.len() {
                        return Err(Failure::new("metadata_limit"));
                    }
                    result.coding_count = head.decoded_content_codings.len() as u64;
                    for (name, field) in head
                        .decoded_content_codings
                        .iter()
                        .zip(&mut fields[head.headers.len()..])
                    {
                        *field = OutputField {
                            name: arena.put(name.as_bytes())?,
                            ..OutputField::default()
                        };
                    }
                    if let Some(history) = head.redirect_history {
                        if history.entries.len() > hops.len() {
                            return Err(Failure::new("metadata_limit"));
                        }
                        result.history_present = 1;
                        result.history_omitted = history.omitted_hops as u64;
                        result.hop_count = history.entries.len() as u64;
                        for (source, target) in history.entries.iter().zip(hops) {
                            *target = Hop {
                                from: arena.put(source.from_url.as_bytes())?,
                                to: arena.put(source.to_url.as_bytes())?,
                                method: arena.put(source.method.as_bytes())?,
                                next_method: arena.put(source.next_method.as_bytes())?,
                                status: u64::from(source.status),
                            };
                        }
                    }
                }
            }
            Ok::<_, Failure>(())
        })();
        if let Err(error) = projection {
            let error = operations::discard_response(completion.operation)
                .err()
                .unwrap_or(error);
            result.error = error.into();
            result.data_length = 0;
        }
        result.arena_length = arena.used as u64;
        if result.error.kind[0] == 0 {
            let mut offset = 0;
            completion.data.visit(|frame| {
                // SAFETY: Projection checked the sum of all frame lengths against
                // the caller's capacity. Each frame occupies the next disjoint span.
                unsafe { output(data.add(offset), frame) };
                offset += frame.len();
            });
        }
        Ok::<_, Failure>(result)
    }));
    let result = match result {
        Ok(Ok(result)) => result,
        _ => return 0,
    };
    // SAFETY: Caller supplies one aligned writable Event for the complete call.
    unsafe {
        ptr::write(event, result);
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_envelope_fields_match_the_flags_and_preserve_zero() -> Result<(), Failure> {
        let proxy = r#"{"proxy":"https://proxy.example","proxy_client_certificate":0}"#;
        let certificate = ProxyEnvelope {
            headers: false,
            client_certificate: true,
        };
        let decoded = certificate.decode(proxy)?;
        assert!(matches!(
            decoded.proxy_client_certificate,
            Some(ProxyCertificateId::Handle(0))
        ));
        for (flags, text, kind) in [
            (
                certificate,
                r#"{"proxy":"https://proxy.example"}"#,
                "invalid_proxy_client_certificate",
            ),
            (
                certificate,
                r#"{"proxy":"https://proxy.example","connect_headers":null,"proxy_client_certificate":0}"#,
                "invalid_connect_headers",
            ),
            (
                ProxyEnvelope {
                    headers: true,
                    client_certificate: false,
                },
                proxy,
                "invalid_proxy_client_certificate",
            ),
        ] {
            assert_eq!(flags.decode(text).err().map(|error| error.kind), Some(kind));
        }
        Ok(())
    }

    // The typed request and completion signatures declared in bindings/go/native.h.
    const _: unsafe extern "C" fn(*const Request, *const u8, usize, *mut Reply) -> u64 =
        phantom_go_request;
    const _: unsafe extern "C" fn(u64, u64, u64, *const u8, usize, *mut Reply) -> u64 =
        phantom_go_operation;
    const _: unsafe extern "C" fn(
        *mut Event,
        *mut OutputField,
        usize,
        *mut Hop,
        usize,
        *mut u8,
        usize,
        *mut u8,
        usize,
    ) -> u64 = phantom_go_wait_event;

    #[test]
    fn typed_request_copies_borrowed_fields_and_keeps_zero_limits() -> Result<(), Failure> {
        let mut method = b"POST".to_vec();
        let mut url = b"http://localhost/".to_vec();
        let name = b"X-Case";
        let mut value = [255, 0];
        let field = Field {
            name: Span {
                pointer: name.as_ptr(),
                length: name.len(),
            },
            value: Span {
                pointer: value.as_ptr(),
                length: value.len(),
            },
            sensitive: 1,
        };
        let mut wire = Request {
            client: 1,
            method: Span {
                pointer: method.as_ptr(),
                length: method.len(),
            },
            url: Span {
                pointer: url.as_ptr(),
                length: url.len(),
            },
            headers: &field,
            header_count: 1,
            trailers: ptr::null(),
            trailer_count: 0,
            flags: 3 | (5 << 5),
            expect_continue: 0,
            budget: 7,
            transfer: 0,
            diagnostics: 0,
            prepared_body: 0,
            upload: 0,
            timeouts: [Timeout {
                mode: 2,
                nanoseconds: 0,
            }; 5],
            decoded_maximum: 0,
            redirect_maximum: 0,
            credential_headers: ptr::null(),
            credential_header_count: 0,
            redirect_history: 0,
            retry: ptr::null(),
        };
        // SAFETY: The nested pointers lend live, aligned owned arrays for this call.
        let command = unsafe { request(&wire)? };
        method.fill(b'!');
        url.fill(b'!');
        value.fill(0);
        let Command::Request {
            method,
            url,
            headers,
            has_body,
            budget,
            timeouts,
            expect_continue_nanoseconds,
            context,
            ..
        } = command
        else {
            return Err(Failure::new("internal"));
        };
        assert_eq!(method, "POST");
        assert_eq!(url, "http://localhost/");
        assert_eq!(headers[0].name, "X-Case");
        assert_eq!(headers[0].value, [255, 0]);
        assert!(headers[0].sensitive);
        assert!(has_body);
        assert_eq!(budget, Some(7));
        assert_eq!(expect_continue_nanoseconds, Some(0));
        assert_eq!(context, policy::RequestContext::FetchUpload);
        assert_eq!(
            timeouts.defaults().total_duration(),
            Some(std::time::Duration::ZERO)
        );
        for code in 10..16 {
            wire.flags = code << 5;
            wire.method = Span {
                pointer: ptr::null(),
                length: 1,
            };
            // SAFETY: Invalid context codes are rejected before nested storage is read.
            let error = unsafe { request(&wire) }.err();
            assert_eq!(error.map(|error| error.kind), Some("invalid_context"));
        }
        Ok(())
    }

    #[test]
    fn upload_operation_distinguishes_data_abort_and_completion() -> Result<(), Failure> {
        for (argument, expected) in [(0, None), (1, Some(false)), (2, Some(true))] {
            let Command::WriteUpload { upload, end } = operation(2, 11, argument)? else {
                return Err(Failure::new("internal"));
            };
            assert_eq!(upload, 11);
            assert_eq!(end, expected);
        }
        assert_eq!(
            operation(2, 11, 3).err().map(|error| error.kind),
            Some("invalid_command")
        );
        Ok(())
    }

    #[test]
    fn foreign_arrays_are_bounded_before_forming_slices() {
        let mut remaining = operations::MAX_COMMAND;
        // SAFETY: A nonzero count with a null pointer is rejected before access.
        let missing = unsafe { fields(ptr::null(), 1, &mut remaining) };
        assert_eq!(missing.err().map(|error| error.kind), Some("input_limit"));
        // SAFETY: The oversized count is rejected before dereferencing the pointer.
        let oversized = unsafe { fields(ptr::null(), 257, &mut remaining) };
        assert_eq!(oversized.err().map(|error| error.kind), Some("input_limit"));
        assert_eq!(remaining, operations::MAX_COMMAND);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn typed_layout_matches_the_64_bit_c_contract() {
        macro_rules! assert_layout {
            ($record:ident, $size:literal, $alignment:literal, {
                $($field:ident: $offset:literal),+ $(,)?
            }) => {
                assert_eq!(
                    size_of::<$record>(),
                    $size,
                    concat!(stringify!($record), " size"),
                );
                assert_eq!(
                    align_of::<$record>(),
                    $alignment,
                    concat!(stringify!($record), " alignment"),
                );
                $(assert_eq!(
                    std::mem::offset_of!($record, $field),
                    $offset,
                    concat!(stringify!($record), ".", stringify!($field), " offset"),
                );)+
            };
        }

        assert_layout!(Span, 16, 8, { pointer: 0, length: 8 });
        assert_layout!(Field, 40, 8, { name: 0, value: 16, sensitive: 32 });
        assert_layout!(Timeout, 16, 8, { mode: 0, nanoseconds: 8 });
        assert_layout!(Retry, 96, 8, {
            flags: 0,
            connection_maximum: 8,
            connection_delay: 16,
            connection_maximum_delay: 24,
            statuses: 32,
            status_count: 40,
            status_maximum: 48,
            status_delay: 56,
            status_maximum_delay: 64,
            retry_after: 72,
            unprocessed: 80,
            maximum: 88,
        });
        assert_layout!(Request, 256, 8, {
            client: 0,
            method: 8,
            url: 24,
            headers: 40,
            header_count: 48,
            trailers: 56,
            trailer_count: 64,
            flags: 72,
            expect_continue: 80,
            budget: 88,
            transfer: 96,
            diagnostics: 104,
            prepared_body: 112,
            upload: 120,
            timeouts: 128,
            decoded_maximum: 208,
            redirect_maximum: 216,
            credential_headers: 224,
            credential_header_count: 232,
            redirect_history: 240,
            retry: 248,
        });
        assert_layout!(Error, 192, 1, { kind: 0, protocol: 64, timeout_phase: 128 });
        assert_layout!(Reply, 200, 8, { operation: 0, error: 8 });
        assert_layout!(Slice, 16, 8, { offset: 0, length: 8 });
        assert_layout!(OutputField, 40, 8, { name: 0, value: 16, sensitive: 32 });
        assert_layout!(Hop, 72, 8, { from: 0, to: 16, method: 32, next_method: 48, status: 64 });
        assert_layout!(Event, 336, 8, {
            operation: 0,
            kind: 8,
            body: 16,
            status: 24,
            protocol: 32,
            redirects: 40,
            setup_retries: 48,
            history_present: 56,
            history_omitted: 64,
            part: 72,
            trailer_state: 80,
            field_count: 88,
            hop_count: 96,
            coding_count: 104,
            arena_length: 112,
            data_length: 120,
            effective_url: 128,
            error: 144,
        });
    }
}
