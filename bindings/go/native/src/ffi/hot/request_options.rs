//! Optional protocol and route selection for ordinary requests.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

use super::{
    ProxyAuth, ProxyEnvelope, Reply, Request, Span, bytes, proxy_texts, request_with_budget,
    selected_proxy_route, sse, submitted,
};
use crate::{
    client::{ConnectStrategy, ConnectUdpTransport, ProxyProtocol, RequestSelection},
    error::Failure,
    operations::{self, Command},
};

const PROXY_CREDENTIALS: u64 = 1;
const STREAM_EVENTS: u64 = 2;
const REDIRECT_CALLBACK: u64 = 4;
const PROXY_HTTP2: u64 = 8;
const PROXY_DIGEST: u64 = 16;
const PROXY_LEGACY_MD5: u64 = 32;
const PROXY_CONNECT_HEADERS: u64 = 64;
const PROXY_SPECULATIVE_TLS: u64 = 128;
const PROXY_CLIENT_CERTIFICATE: u64 = 256;

#[repr(C)]
struct RequestOptions {
    protocol: u64,
    route: u64,
    flags: u64,
    header_hooks: u64,
    hook_phases: u64,
    sse_line: u64,
    sse_event: u64,
    proxy: Span,
    username: Span,
    password: Span,
}

struct Submission {
    selection: RequestSelection,
    hooks: usize,
    redirects: bool,
    phases: u8,
}

unsafe fn route(
    options: &RequestOptions,
    remaining: &mut usize,
) -> Result<Option<phantom::Route>, Failure> {
    let connect_udp = if (3..=5).contains(&options.route) {
        ConnectUdpTransport::from_code(options.route - 2)?
    } else {
        None
    };
    let proxy_http2 = options.flags & PROXY_HTTP2 != 0;
    let envelope = ProxyEnvelope {
        headers: options.flags & PROXY_CONNECT_HEADERS != 0,
        client_certificate: options.flags & PROXY_CLIENT_CERTIFICATE != 0,
    };
    let speculative = options.flags & PROXY_SPECULATIVE_TLS != 0;
    let digest = options.flags & PROXY_DIGEST != 0;
    if connect_udp.is_some() {
        if proxy_http2 || digest || envelope.headers || speculative || envelope.client_certificate {
            return Err(Failure::new("conflicting_proxy_route"));
        }
        if options.proxy.length == 0 {
            return Err(Failure::new("invalid_connect_udp_proxy"));
        }
    }
    if envelope.client_certificate && (options.route != 2 || options.proxy.length == 0) {
        return Err(Failure::new("invalid_proxy_client_certificate"));
    }
    if speculative && (options.route != 2 || options.proxy.length == 0 || proxy_http2 || digest) {
        return Err(Failure::new("invalid_connect_strategy"));
    }
    if envelope.headers && (options.route != 2 || options.proxy.length == 0) {
        return Err(Failure::new("invalid_connect_headers"));
    }
    if proxy_http2 && (options.route != 2 || options.proxy.length == 0) {
        return Err(Failure::new("invalid_proxy_protocol"));
    }
    let credentials = options.flags & PROXY_CREDENTIALS != 0;
    let auth = ProxyAuth::decode(credentials, digest, options.flags & PROXY_LEGACY_MD5 != 0)?;
    if (credentials && (!(2..=5).contains(&options.route) || options.proxy.length == 0))
        || (!credentials && (options.username.length != 0 || options.password.length != 0))
    {
        return Err(Failure::new("invalid_proxy_credentials"));
    }
    match options.route {
        0 if options.proxy.length == 0 => Ok(None),
        1 if options.proxy.length == 0 => Ok(Some(phantom::Route::direct())),
        2..=5 => {
            // SAFETY: The caller lends all spans through this synchronous copy.
            let (proxy, username, password) = unsafe {
                proxy_texts(
                    options.proxy,
                    options.username,
                    options.password,
                    remaining,
                    connect_udp.is_some(),
                    auth,
                    envelope,
                )?
            };
            selected_proxy_route(
                Some(&proxy),
                ProxyProtocol::from_http2_flag(proxy_http2),
                auth.credentials(username, password),
                connect_udp,
                envelope,
                ConnectStrategy::from_speculative_flag(speculative),
            )
            .map(Some)
        }
        _ => Err(Failure::new("invalid_command")),
    }
}

unsafe fn decode(
    request: &Request,
    options: &RequestOptions,
) -> Result<(Command, Submission), Failure> {
    if options.flags
        & !(PROXY_CREDENTIALS
            | STREAM_EVENTS
            | REDIRECT_CALLBACK
            | PROXY_HTTP2
            | PROXY_DIGEST
            | PROXY_LEGACY_MD5
            | PROXY_CONNECT_HEADERS
            | PROXY_SPECULATIVE_TLS
            | PROXY_CLIENT_CERTIFICATE)
        != 0
    {
        return Err(Failure::new("invalid_command"));
    }
    if options.header_hooks > 256 {
        return Err(Failure::new("invalid_header_hooks"));
    }
    if options.hook_phases > 7 {
        return Err(Failure::new("invalid_request_hooks"));
    }
    let protocol = match options.protocol {
        0 => None,
        1 => Some("h1"),
        2 => Some("h2"),
        3 => Some("h3"),
        4 => Some("negotiated"),
        _ => return Err(Failure::new("invalid_protocol")),
    };
    let limits = if options.flags & STREAM_EVENTS != 0 {
        Some(sse::limits(options.sse_line, options.sse_event)?)
    } else {
        if options.sse_line != 0 || options.sse_event != 0 {
            return Err(Failure::new("invalid_sse_limits"));
        }
        None
    };

    let mut remaining = operations::MAX_COMMAND;
    // SAFETY: Both descriptors lend nested input for this call. Each helper
    // checks its spans against the shared bound and copies them synchronously.
    let (route, mut command) = unsafe {
        (
            route(options, &mut remaining)?,
            request_with_budget(request, &mut remaining)?,
        )
    };
    if let Command::Request { events, .. } = &mut command {
        *events = limits;
    }
    Ok((
        command,
        Submission {
            selection: RequestSelection { protocol, route },
            hooks: options.header_hooks as usize,
            redirects: options.flags & REDIRECT_CALLBACK != 0,
            phases: options.hook_phases as u8,
        },
    ))
}

// SAFETY: This pointer-free symbol negotiates the separate request options ABI.
#[unsafe(no_mangle)]
extern "C" fn phantom_go_request_options_version() -> u64 {
    1
}

// SAFETY: Both aligned descriptors and their nested spans, the body, and one
// writable aligned reply are lent for this call. No foreign pointer is retained.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_request_with_options(
    request: *const Request,
    body: *const u8,
    length: usize,
    options: *const RequestOptions,
    reply: *mut Reply,
) -> u64 {
    if request.is_null() || options.is_null() || reply.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: The caller lends both aligned descriptors and all nested spans.
        let (command, submission) = unsafe { decode(&*request, &*options)? };
        // SAFETY: bytes bounds and validates the call-scoped body span.
        let body = unsafe {
            bytes(
                Span {
                    pointer: body,
                    length,
                },
                operations::MAX_UPLOAD,
            )?
        };
        operations::execute_with_request_options(
            command,
            body,
            submission.hooks,
            submission.redirects,
            submission.phases,
            submission.selection,
        )
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller lends one aligned writable Reply for this call.
    unsafe {
        ptr::write(reply, submitted(result));
    }
    1
}

#[cfg(test)]
mod tests;
