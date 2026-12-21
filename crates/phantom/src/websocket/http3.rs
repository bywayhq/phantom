//! HTTP/3 WebSocket opening handshakes over extended CONNECT (RFC 9220).

#[cfg(feature = "cookies")]
use std::sync::Arc;

use phantom_net::http3::{Http3ConnectorErrorKind, Http3ExtendedProtocol};
use tracing::Span;

use super::connection::EngineOffer;
use super::{
    ResolvedWebSocket, WebSocket, WebSocketError, WebSocketRequestBuilder, WebSocketTransport,
    handshake::{prepare_extended_connect, validate_extended_connect_response},
};
#[cfg(feature = "cookies")]
use crate::CookieJar;
use crate::{
    HttpProtocol, RequestError, RequestTimeouts, RetryPolicy, Route,
    retry::ConnectionSetupRetryState,
    session::http3_pool::{Http3ExtendedConnect, Http3SetupControl, Http3TransportTarget},
    timeout::TimeoutBudget,
};

impl WebSocketRequestBuilder {
    /// Opens the WebSocket as an extended CONNECT stream on a connection
    /// from the client's HTTP/3 pool, reusing one to the same origin and
    /// route when it has room.
    ///
    /// Everything that can be checked without the network is checked first:
    /// the scheme, the route, the profile's extended CONNECT pseudo-header
    /// order, and the opening fields. A failure after the stream was sent is
    /// returned without another attempt or protocol.
    pub(super) async fn connect_http3(
        self,
        request_span: &Span,
    ) -> Result<WebSocket, WebSocketError> {
        let Self {
            client,
            selection: _,
            request,
            headers,
            http2_headers: _,
            replaced_policy_headers: _,
            limits,
            route,
            #[cfg(feature = "websocket-deflate")]
            permessage_deflate,
            handshake_timeout: _,
            retry_policy: _,
            #[cfg(feature = "cookies")]
                retry_cookies: _,
        } = self;
        let selected_route = request.selected_route(&client, route.as_ref());
        let route = &selected_route;
        // RFC 9220 tunnels over QUIC, which always carries TLS, so `ws://`
        // has no HTTP/3 form; an HTTP proxy route cannot carry QUIC.
        if request.transport != WebSocketTransport::Tls || matches!(route, Route::HttpProxy(_)) {
            return Err(WebSocketError::request(RequestError::unsupported_route(
                HttpProtocol::Http3,
            )));
        }
        let connector = client
            .inner
            .transport
            .connectors_for(&request.endpoint)
            .http3
            .ok_or_else(|| WebSocketError::protocol_unavailable(HttpProtocol::Http3))?;
        let authority = request.endpoint.authority().as_str();
        // A profile without an extended CONNECT pseudo-header order fails
        // here, before the cookie jar is read or any I/O starts.
        connector
            .validate_extended_connect(
                Http3ExtendedProtocol::WebSocket,
                authority,
                &request.target,
                &[],
            )
            .map_err(|error| match error.kind() {
                Http3ConnectorErrorKind::ProtocolConfiguration => {
                    WebSocketError::protocol_unavailable(HttpProtocol::Http3)
                }
                _ => WebSocketError::request(RequestError::http3(error)),
            })?;

        #[cfg(feature = "cookies")]
        let cookie_jar = client.state.cookies.as_ref().map(Arc::clone);
        #[cfg(feature = "cookies")]
        let cookie_value = || request.opening_cookies(cookie_jar.as_deref(), None);
        #[cfg(not(feature = "cookies"))]
        let cookie_value = || None;

        let offer = EngineOffer::new(
            limits,
            #[cfg(feature = "websocket-deflate")]
            permessage_deflate,
        )?;
        let prepared = prepare_extended_connect(headers, cookie_value, offer.extension())?;
        connector
            .validate_extended_connect(
                Http3ExtendedProtocol::WebSocket,
                authority,
                &request.target,
                &prepared.headers,
            )
            .map_err(|error| WebSocketError::request(RequestError::http3(error)))?;

        // The handshake timeout bounds the whole attempt, and a
        // `WebSocketRetryPolicy` retries a failed setup with a new attempt,
        // so the pool runs without timeouts or retries of its own.
        let timeout_budget =
            TimeoutBudget::new(RequestTimeouts::new()).map_err(WebSocketError::request)?;
        let mut retries = ConnectionSetupRetryState::new(RetryPolicy::none(), request_span.clone());
        let endpoint = &request.endpoint;
        let leased = client
            .state
            .http3
            .admit(endpoint, route, timeout_budget)
            .await
            .map_err(WebSocketError::request)?
            .connect(
                connector,
                client.inner.transport.connect_udp_proxy.as_deref(),
                endpoint,
                route,
                Http3TransportTarget::for_origin(endpoint),
                timeout_budget,
                &mut retries,
                // A new connection resumes as an ordinary exact H3 request's
                // would, so a pooled connection's ClientHello does not depend
                // on which caller opened it. The CONNECT is not replay-safe
                // and still waits for the handshake.
                Http3SetupControl {
                    early_data: connector.sends_early_data(),
                    ..Http3SetupControl::default()
                },
            )
            .await
            .map_err(WebSocketError::request)?;
        let outcome = leased
            .send_extended_connect(
                connector,
                Http3ExtendedProtocol::WebSocket,
                authority,
                request.target.clone(),
                prepared.headers,
                timeout_budget,
            )
            .await
            .map_err(WebSocketError::request)?;

        finish_http3(
            outcome,
            &request,
            &prepared.offered_protocols,
            offer,
            #[cfg(feature = "cookies")]
            cookie_jar.as_deref(),
        )
        .await
    }
}

async fn finish_http3(
    outcome: Http3ExtendedConnect,
    request: &ResolvedWebSocket,
    offered_protocols: &[Box<str>],
    offer: EngineOffer,
    #[cfg(feature = "cookies")] cookie_jar: Option<&CookieJar>,
) -> Result<WebSocket, WebSocketError> {
    #[cfg(not(feature = "cookies"))]
    let _ = request;
    match outcome {
        Http3ExtendedConnect::Rejected(response) => {
            #[cfg(feature = "cookies")]
            if let Some(jar) = cookie_jar {
                jar.store_response_headers(&request.cookie_url, response.headers());
            }
            Err(WebSocketError::rejected(*response))
        }
        Http3ExtendedConnect::Accepted { response, stream } => {
            let selected_protocol = validate_extended_connect_response(
                http::Version::HTTP_3,
                response.version(),
                response.headers(),
                offered_protocols,
                offer.extension().is_some(),
            )?;
            let engine = offer.accept(response.headers())?;
            #[cfg(feature = "cookies")]
            if let Some(jar) = cookie_jar {
                jar.store_response_headers(&request.cookie_url, response.headers());
            }
            Ok(WebSocket::new_http3(stream, *response, selected_protocol, engine).await)
        }
    }
}
