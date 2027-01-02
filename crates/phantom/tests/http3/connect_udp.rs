//! Exact HTTP/3 over RFC 9298 CONNECT-UDP (MASQUE) proxies reached over
//! HTTP/3, HTTP/2 extended CONNECT, or HTTP/1.1 Upgrade.

use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::BodyExt;
use phantom::{
    Client, ClientBuilder, ConnectUdpProxy, HttpProtocol, RequestError, RequestErrorKind,
    RequestHeader, RetryPolicy, Route,
    profile::{
        ClientProfile, Http2PseudoHeader, Http3ClientSettings, Http3Setting, browser::chrome,
    },
};
use phantom_net::http3::{ConnectUdpError, ConnectUdpErrorKind};
use tokio::{sync::watch, task::JoinHandle, time::timeout};
use tracing::{
    Dispatch, Event, Metadata, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
    span::{Attributes, Id, Record},
    subscriber::Interest,
};

use crate::support::{
    client_certificate as client_certificate_support, h3 as h3_support, masque as masque_support,
    tls as tls_support, tracing as tracing_support, tunnel_proxy::finish_with_cleanup,
};
use client_certificate_support::{ClientIdentity, presented_leaf, quic_endpoint_requiring};
use h3_support::server_endpoint;
use masque_support::{
    MasqueProxy, MasqueStreamProxy, ProxyMode, StreamLeg, StreamMode, masque_client_settings,
};
use tls_support::{TestIdentity, TestResult, tls_settings};
use tracing_support::OutcomeSubscriber;

mod origin_tasks;
mod sharing;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[tokio::test]
async fn exact_h3_over_connect_udp_completes_request() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let client = client_owner.insert(client(&origin_identity, &proxy_identity, proxy)?);

            let response = client
                .get(&origin.uri("/hello"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.into_body().collect().await?.to_bytes(), "/hello");
            assert_eq!(proxy.requests().len(), 1);
            assert_eq!(origin.requests(), ["/hello"]);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn connect_udp_proxy_never_receives_the_client_certificate() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let client_identity = ClientIdentity::p256()?;
        let origin = Origin::serve(quic_endpoint_requiring(
            &origin_identity,
            &client_identity.authority_der,
        )?);
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn_requesting_client_certificates(
                &proxy_identity,
                ProxyMode::Relay,
                &client_identity.authority_der,
            )?);
            let client = client_owner.insert(
                client_builder(&origin_identity, &proxy_identity)
                    .route(Route::connect_udp(ConnectUdpProxy::new(&proxy.template())?))
                    .client_certificate(client_identity.certificate()?)
                    .build()?,
            );

            let response = client
                .get(&origin.uri("/authenticated"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(proxy.connections(), 1);
            assert_eq!(proxy.client_certificates(), 0);
            assert_eq!(origin.presented(), [Some(client_identity.leaf_der)]);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn connect_udp_emits_template_path_protocol_and_capsule_field() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let route = Route::connect_udp(
                ConnectUdpProxy::new(&proxy.template())?
                    .header(RequestHeader::new("x-masque-client", "phantom")),
            );
            let client = client_owner.insert(
                client_builder(&origin_identity, &proxy_identity)
                    .route(route)
                    .build()?,
            );

            client
                .get(&origin.uri("/fields"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;

            let requests = proxy.requests();
            let [request] = requests.as_slice() else {
                return Err("proxy did not observe exactly one CONNECT-UDP request".into());
            };
            assert_eq!(request.method, "CONNECT");
            assert_eq!(request.protocol.as_deref(), Some("connect-udp"));
            assert_eq!(request.scheme.as_deref(), Some("https"));
            assert_eq!(
                request.authority.as_deref(),
                Some(format!("127.0.0.1:{}", proxy.address.port()).as_str())
            );
            assert_eq!(
                request.path,
                format!(
                    "/.well-known/masque/udp/127.0.0.1/{}/",
                    origin.address.port()
                )
            );
            assert_eq!(
                request.fields,
                [
                    ("capsule-protocol".to_owned(), b"?1".to_vec()),
                    ("x-masque-client".to_owned(), b"phantom".to_vec()),
                ]
            );
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn connect_udp_route_reuses_session_for_compatible_requests() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let client = client_owner.insert(client(&origin_identity, &proxy_identity, proxy)?);

            for path in ["/first", "/second"] {
                let response = client
                    .get(&origin.uri(path))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await?;
                assert_eq!(response.into_body().collect().await?.to_bytes(), path);
            }

            assert_eq!(proxy.connections(), 1);
            assert_eq!(proxy.requests().len(), 1);
            assert_eq!(origin.connections(), 1);
            assert_eq!(origin.requests(), ["/first", "/second"]);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn proxy_without_extended_connect_fails_without_origin_io() -> TestResult<()> {
    assert_setup_failure(
        ProxyMode::WithoutExtendedConnect,
        ConnectUdpErrorKind::ExtendedConnectUnavailable,
    )
    .await
}

#[tokio::test]
async fn proxy_without_h3_datagram_fails_typed() -> TestResult<()> {
    assert_setup_failure(
        ProxyMode::WithoutH3Datagram,
        ConnectUdpErrorKind::DatagramUnavailable,
    )
    .await
}

async fn assert_setup_failure(mode: ProxyMode, expected: ConnectUdpErrorKind) -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, mode)?);
            let client = client_owner.insert(client(&origin_identity, &proxy_identity, proxy)?);

            let error = client
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("CONNECT-UDP setup unexpectedly succeeded")?;

            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(error.protocol(), Some(HttpProtocol::Http3));
            assert_eq!(connect_udp_kind(&error), Some(expected));
            assert!(proxy.requests().is_empty());
            assert_eq!(origin.connections(), 0);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn proxy_rejection_is_typed_without_direct_fallback() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy =
                proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Reject(403))?);
            let client = client_owner.insert(client(&origin_identity, &proxy_identity, proxy)?);

            let error = client
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("rejected CONNECT-UDP request succeeded")?;

            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            let rejection = connect_udp_error(&error).ok_or("rejection lost its typed source")?;
            assert_eq!(rejection.kind(), ConnectUdpErrorKind::Rejected);
            assert_eq!(rejection.status(), Some(StatusCode::FORBIDDEN));
            assert!(rejection.to_string().contains("403"));
            assert_eq!(proxy.requests().len(), 1);
            assert_eq!(origin.connections(), 0);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn origin_and_proxy_trust_roots_are_independent() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let mut origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut origin_only_owner = None;
        let mut proxy_only_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let route = Route::connect_udp(ConnectUdpProxy::new(&proxy.template())?);

            // The origin root authenticates only the origin, never the proxy.
            let origin_only = origin_only_owner.insert(
                Client::builder(profile())
                    .add_root_certificate_der(origin_identity.root_der.clone())
                    .add_root_certificate_der(proxy_identity.root_der.clone())
                    .route(route.clone())
                    .build()?,
            );
            let error = origin_only
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("proxy was authenticated with origin roots")?;
            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(
                connect_udp_kind(&error),
                Some(ConnectUdpErrorKind::Handshake)
            );
            assert!(proxy.requests().is_empty());
            assert_eq!(origin.connections(), 0);

            // The proxy root authenticates only the proxy, never the origin.
            let proxy_only = proxy_only_owner.insert(
                Client::builder(profile())
                    .add_proxy_root_certificate_der(origin_identity.root_der.clone())
                    .add_proxy_root_certificate_der(proxy_identity.root_der.clone())
                    .route(route)
                    .build()?,
            );
            let error = proxy_only
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("origin was authenticated with proxy roots")?;
            assert_eq!(error.kind(), RequestErrorKind::Tls);
            origin.expect_certificate_rejection(&error)?;
            assert_eq!(connect_udp_kind(&error), None);
            assert_eq!(proxy.requests().len(), 1);
            assert!(origin.requests().is_empty());
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[cfg(feature = "danger-disable-verification")]
#[tokio::test]
async fn disabled_origin_authentication_keeps_connect_udp_proxy_verification() -> TestResult<()> {
    bounded(async {
        let origin_identity = TestIdentity::generate_for_dns("wrong.example")?;
        let proxy_identity = TestIdentity::generate()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut untrusted_proxy_owner = None;
        let mut trusted_proxy_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let route = Route::connect_udp(ConnectUdpProxy::new(&proxy.template())?);
            let untrusted_proxy = untrusted_proxy_owner.insert(
                Client::builder(profile())
                    .server_authentication(phantom::ServerAuthentication::DangerDisabled)
                    .route(route.clone())
                    .build()?,
            );
            let error = untrusted_proxy
                .get(&origin.uri("/authentication"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("disabled origin authentication also bypassed proxy authentication")?;
            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(
                connect_udp_kind(&error),
                Some(ConnectUdpErrorKind::Handshake)
            );
            assert!(proxy.requests().is_empty());
            assert_eq!(origin.connections(), 0);

            let trusted_proxy = trusted_proxy_owner.insert(
                Client::builder(profile())
                    .server_authentication(phantom::ServerAuthentication::DangerDisabled)
                    .add_proxy_root_certificate_der(proxy_identity.root_der)
                    .route(route)
                    .build()?,
            );
            let response = trusted_proxy
                .get(&origin.uri("/authentication"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await?.to_bytes(),
                "/authentication"
            );
            assert_eq!(proxy.requests().len(), 1);
            assert_eq!(origin.connections(), 1);
            assert_eq!(origin.requests(), ["/authentication"]);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn connect_udp_route_rejects_h1_h2_negotiated_and_websocket_before_io() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let proxy = MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?;
        let client = client(&origin_identity, &proxy_identity, &proxy)?;
        let uri = "https://127.0.0.1:9/";

        for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
            let error = client
                .get(uri)?
                .protocol(protocol)
                .send()
                .await
                .err()
                .ok_or("TCP protocol accepted a CONNECT-UDP route")?;
            assert_eq!(error.kind(), RequestErrorKind::UnsupportedRoute);
            assert_eq!(error.protocol(), Some(protocol));
        }
        let error = client
            .get(uri)?
            .send()
            .await
            .err()
            .ok_or("negotiated request accepted a CONNECT-UDP route")?;
        assert_eq!(error.kind(), RequestErrorKind::UnsupportedRoute);

        #[cfg(feature = "websocket")]
        for uri in ["wss://127.0.0.1:9/", "ws://127.0.0.1:9/"] {
            let error = client
                .websocket(uri)?
                .connect()
                .await
                .err()
                .ok_or("WebSocket accepted a CONNECT-UDP route")?;
            assert_eq!(error.kind(), phantom::WebSocketErrorKind::UnsupportedRoute);
        }

        assert_eq!(proxy.connections(), 0);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn zero_udp_target_port_fails_before_http1_proxy_io() -> TestResult<()> {
    zero_port_before_tcp_proxy_io(StreamLeg::Http1).await
}

#[tokio::test]
async fn zero_udp_target_port_fails_before_http2_proxy_io() -> TestResult<()> {
    zero_port_before_tcp_proxy_io(StreamLeg::Http2).await
}

async fn zero_port_before_tcp_proxy_io(leg: StreamLeg) -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let template = format!(
            "https://{}/.well-known/masque/udp/{{target_host}}/{{target_port}}/",
            listener.local_addr()?
        );
        let client = leg_client(
            &origin_identity,
            &proxy_identity,
            leg_proxy(&template, leg)?,
        )?;
        let request = client
            .get("https://127.0.0.1:0/")?
            .protocol(HttpProtocol::Http3);
        let error = tokio::select! {
            result = request.send() => result.err().ok_or("zero UDP target was accepted")?,
            incoming = listener.accept() => {
                drop(incoming?);
                return Err("zero UDP target caused TCP proxy I/O".into());
            }
        };
        assert_eq!(error.kind(), RequestErrorKind::InvalidTarget);
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "a TCP proxy connection followed the invalid-target error"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn zero_udp_target_port_fails_before_http3_proxy_io() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let (address, endpoint) = server_endpoint(&proxy_identity)?;
        let proxy = ConnectUdpProxy::new(&format!(
            "https://{address}/.well-known/masque/udp/{{target_host}}/{{target_port}}/"
        ))?;
        let client = client_builder(&origin_identity, &proxy_identity)
            .route(Route::connect_udp(proxy))
            .build()?;
        let request = client
            .get("https://127.0.0.1:0/")?
            .protocol(HttpProtocol::Http3);
        let error = tokio::select! {
            result = request.send() => result.err().ok_or("zero UDP target was accepted")?,
            incoming = endpoint.accept() => {
                drop(incoming.ok_or("proxy endpoint closed before observation")?);
                return Err("zero UDP target caused QUIC proxy I/O".into());
            }
        };
        assert_eq!(error.kind(), RequestErrorKind::InvalidTarget);
        assert!(
            timeout(Duration::from_millis(100), endpoint.accept())
                .await
                .is_err(),
            "a QUIC proxy connection followed the invalid-target error"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn direct_route_keeps_port_zero_request_targets_valid() -> TestResult<()> {
    let client = Client::builder(profile()).route(Route::Direct).build()?;
    for protocol in [
        HttpProtocol::Http1,
        HttpProtocol::Http2,
        HttpProtocol::Http3,
    ] {
        let _request = client.get("https://127.0.0.1:0/")?.protocol(protocol);
    }
    Ok(())
}

#[tokio::test]
async fn mtu_config_that_cannot_fit_an_initial_fails_before_io() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let proxy = MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?;
        let base = masque_client_settings();
        let mut small_datagrams = base.quic_transport().clone();
        small_datagrams.max_datagram_frame_size = Some(1_024);
        let mut without_h3_datagram = base.http3().clone();
        without_h3_datagram
            .initial_settings
            .retain(|setting| !matches!(setting, Http3Setting::H3Datagram(_)));

        for settings in [
            Http3ClientSettings::new(
                base.tls().clone(),
                small_datagrams,
                base.http3().clone(),
                base.request().clone(),
            ),
            Http3ClientSettings::new(
                base.tls().clone(),
                base.quic_transport().clone(),
                without_h3_datagram,
                base.request().clone(),
            ),
        ] {
            let client = Client::builder(ClientProfile::new(tls_settings()).with_http3(settings))
                .add_root_certificate_der(origin_identity.root_der.clone())
                .add_proxy_root_certificate_der(proxy_identity.root_der.clone())
                .route(Route::connect_udp(ConnectUdpProxy::new(&proxy.template())?))
                .build()?;
            let error = client
                .get("https://127.0.0.1:9/")?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("outer profile without datagram capacity was accepted")?;
            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(
                connect_udp_kind(&error),
                Some(ConnectUdpErrorKind::Configuration)
            );
        }
        assert_eq!(proxy.connections(), 0);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn connect_udp_retries_only_outer_connect_failures() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let retries = RetryPolicy::connection_failures(
            NonZeroUsize::new(2).ok_or("invalid retry count")?,
            Duration::ZERO,
        );

        // An unresolvable proxy is an outer setup failure: every retry makes
        // a fresh attempt on the same CONNECT-UDP route.
        let unresolvable = Route::connect_udp(ConnectUdpProxy::new(
            "https://masque-proxy.invalid/.well-known/masque/udp/{target_host}/{target_port}/",
        )?);
        let unresolvable_client = client_builder(&origin_identity, &proxy_identity)
            .route(unresolvable)
            .retry_policy(retries)
            .build()?;
        let subscriber = OutcomeSubscriber::default();
        let error = unresolvable_client
            .get("https://127.0.0.1:9/")?
            .protocol(HttpProtocol::Http3)
            .send()
            .with_subscriber(subscriber.dispatch())
            .await
            .err()
            .ok_or("unresolvable proxy succeeded")?;
        assert_eq!(connect_udp_kind(&error), Some(ConnectUdpErrorKind::Resolve));
        assert_eq!(
            subscriber.retries_performed_for("client.request").last(),
            Some(&2)
        );

        // A proxy rejection and an inner handshake failure are terminal.
        let mut origin = Origin::spawn(&origin_identity)?;
        let mut rejecting_owner = None;
        let mut relaying_owner = None;
        let mut terminal_client_owners = Vec::new();

        let result = async {
            let rejecting = rejecting_owner
                .insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Reject(502))?);
            let relaying =
                relaying_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let untrusted_origin = Client::builder(profile())
                .add_proxy_root_certificate_der(proxy_identity.root_der.clone())
                .route(Route::connect_udp(ConnectUdpProxy::new(
                    &relaying.template(),
                )?))
                .retry_policy(retries)
                .build()?;
            for (terminal_client, proxy, kind) in [
                (
                    client(&origin_identity, &proxy_identity, rejecting)?,
                    &*rejecting,
                    RequestErrorKind::Proxy,
                ),
                (untrusted_origin, &*relaying, RequestErrorKind::Tls),
            ] {
                terminal_client_owners.push(terminal_client.clone());
                let subscriber = OutcomeSubscriber::default();
                let error = terminal_client
                    .get(&origin.uri("/"))?
                    .protocol(HttpProtocol::Http3)
                    .retry_policy(retries)
                    .send()
                    .with_subscriber(subscriber.dispatch())
                    .await
                    .err()
                    .ok_or("terminal CONNECT-UDP failure succeeded")?;
                assert_eq!(error.kind(), kind);
                if kind == RequestErrorKind::Tls {
                    origin.expect_certificate_rejection(&error)?;
                }
                assert_eq!(proxy.requests().len(), 1);
                assert!(observed_zero_request_retries(&subscriber));
            }
            assert!(origin.requests().is_empty());
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn outer_close_fails_inner_connection_and_invalidates_pool_entry() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;
        let mut client_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let client = client_owner.insert(client(&origin_identity, &proxy_identity, proxy)?);

            let response = client
                .get(&origin.uri("/stall"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;
            let mut body = response.into_body();
            let first = body
                .frame()
                .await
                .ok_or("stalled body ended early")??
                .into_data()
                .map_err(|_| "stalled body sent trailers")?;
            assert_eq!(first, "partial");

            proxy.close_connections();
            let failure = timeout(TEST_TIMEOUT, body.collect())
                .await
                .map_err(|source| {
                    ConnectUdpDeadline::new(
                        "inner body did not fail after the outer connection closed",
                        source,
                    )
                })?;
            let error = failure
                .err()
                .ok_or("inner body completed after the outer connection closed")?;
            assert_eq!(error.protocol(), Some(HttpProtocol::Http3));
            proxy.reopen();

            let response = client
                .get(&origin.uri("/after-close"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;
            assert_eq!(
                response.into_body().collect().await?.to_bytes(),
                "/after-close"
            );
            assert_eq!(proxy.connections(), 2);
            assert_eq!(proxy.requests().len(), 2);
            assert_eq!(origin.connections(), 2);
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn connect_udp_diagnostics_exclude_payloads() -> TestResult<()> {
    bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        let origin = Origin::spawn(&origin_identity)?;
        let mut proxy_owner = None;

        let result = async {
            let proxy = proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Relay)?);
            let route = Route::connect_udp(
                ConnectUdpProxy::new(&proxy.template())?
                    .header(RequestHeader::new("x-masque-secret", "proxy-credential")),
            );
            let client = client_builder(&origin_identity, &proxy_identity)
                .route(route)
                .build()?;
            let capture = FieldCapture::default();

            let body = async {
                let response = client
                    .get(&origin.uri("/payload-secret"))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await?;
                Ok::<_, RequestError>(response.into_body().collect().await?.to_bytes())
            }
            .with_subscriber(capture.dispatch())
            .await?;
            assert_eq!(body, "/payload-secret");
            drop(client);

            timeout(TEST_TIMEOUT, async {
                while capture
                    .values("proxy.connect_udp", "dropped_unknown_context")
                    .is_empty()
                {
                    tokio::time::sleep(POLL_INTERVAL).await;
                }
            })
            .await
            .map_err(|source| {
                ConnectUdpDeadline::new("tunnel drop counters were not recorded", source)
            })?;

            assert_eq!(
                capture.values("proxy.connect_udp", "proxy_protocol"),
                ["connect-udp"]
            );
            assert_eq!(capture.values("proxy.connect_udp", "status"), ["200"]);
            assert_eq!(capture.values("proxy.connect_udp", "outcome"), ["accepted"]);
            for field in [
                "dropped_overflow",
                "dropped_early",
                "dropped_malformed",
                "dropped_oversized",
                "dropped_send",
            ] {
                assert_eq!(
                    capture.values("proxy.connect_udp", field).len(),
                    1,
                    "{field}"
                );
            }
            let recorded = capture.all_values();
            for secret in ["proxy-credential", "payload-secret", "unknown-context"] {
                assert!(
                    !recorded.iter().any(|value| value.contains(secret)),
                    "diagnostics recorded {secret}"
                );
            }
            Ok(())
        }
        .await;
        finish_with_cleanup(result, origin.finish().await)
    })
    .await
}

#[tokio::test]
async fn exact_h3_completes_over_http1_upgrade_leg_with_capsule_framing() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;
        let mut client_owner = None;

        async {
            stream_proxies.push(
                MasqueStreamProxy::spawn(&proxy_identity, StreamLeg::Http1, StreamMode::Relay)
                    .await?,
            );
            let proxy = stream_proxies
                .last_mut()
                .ok_or("MASQUE proxy owner missing")?;
            let route = ConnectUdpProxy::new(&proxy.template())?
                .with_http1_transport()
                .header(RequestHeader::new("X-Masque-Client", "phantom"));
            let client = client_owner.insert(leg_client(&origin_identity, &proxy_identity, route)?);

            for path in ["/upgrade", "/reused"] {
                let response = client
                    .get(&origin.uri(path))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await?;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.into_body().collect().await?.to_bytes(), path);
            }

            let requests = proxy.requests();
            let [request] = requests.as_slice() else {
                return Err("proxy did not observe exactly one Upgrade request".into());
            };
            let expected = format!(
                "GET /.well-known/masque/udp/127.0.0.1/{}/ HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\
             Capsule-Protocol: ?1\r\nX-Masque-Client: phantom\r\n\r\n",
                origin.address.port(),
                proxy.address.port()
            );
            assert_eq!(request.head.as_deref(), Some(expected.as_bytes()));
            assert_capsule_framing(&proxy.client_capsules())?;
            assert_eq!(proxy.connections(), 1);
            assert_eq!(origin.connections(), 1);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn exact_h3_completes_over_http2_extended_connect_leg() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;
        let mut client_owner = None;

        async {
            stream_proxies.push(
                MasqueStreamProxy::spawn(&proxy_identity, StreamLeg::Http2, StreamMode::Relay)
                    .await?,
            );
            let proxy = stream_proxies
                .last_mut()
                .ok_or("MASQUE proxy owner missing")?;
            let route = ConnectUdpProxy::new(&proxy.template())?
                .with_http2_transport()
                .header(RequestHeader::new("x-masque-client", "phantom"));
            let client = client_owner.insert(leg_client(&origin_identity, &proxy_identity, route)?);

            let response = client
                .get(&origin.uri("/extended"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await?.to_bytes(),
                "/extended"
            );

            let requests = proxy.requests();
            let [request] = requests.as_slice() else {
                return Err("proxy did not observe exactly one extended CONNECT".into());
            };
            assert_eq!(request.method, "CONNECT");
            assert_eq!(request.protocol.as_deref(), Some("connect-udp"));
            assert_eq!(request.scheme.as_deref(), Some("https"));
            assert_eq!(
                request.authority.as_deref(),
                Some(format!("127.0.0.1:{}", proxy.address.port()).as_str())
            );
            assert_eq!(
                request.path,
                format!(
                    "/.well-known/masque/udp/127.0.0.1/{}/",
                    origin.address.port()
                )
            );
            assert_eq!(
                request.fields,
                [
                    ("capsule-protocol".to_owned(), b"?1".to_vec()),
                    ("x-masque-client".to_owned(), b"phantom".to_vec()),
                ]
            );
            assert_capsule_framing(&proxy.client_capsules())?;
            assert_eq!(proxy.connections(), 1);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn http2_leg_requires_the_proxy_extended_connect_setting() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;
        let mut client_owner = None;

        async {
            stream_proxies.push(
                MasqueStreamProxy::spawn(
                    &proxy_identity,
                    StreamLeg::Http2,
                    StreamMode::WithoutExtendedConnect,
                )
                .await?,
            );
            let proxy = stream_proxies
                .last_mut()
                .ok_or("MASQUE proxy owner missing")?;
            let route = ConnectUdpProxy::new(&proxy.template())?.with_http2_transport();
            let client = client_owner.insert(leg_client(&origin_identity, &proxy_identity, route)?);

            let error = client
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("HTTP/2 leg ignored the missing extended CONNECT setting")?;
            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(
                connect_udp_kind(&error),
                Some(ConnectUdpErrorKind::ExtendedConnectUnavailable)
            );
            assert!(proxy.requests().is_empty());
            assert_eq!(origin.connections(), 0);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn http2_leg_without_profile_extended_connect_order_fails_before_io() -> TestResult<()> {
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        stream_proxies.push(
            MasqueStreamProxy::spawn(&proxy_identity, StreamLeg::Http2, StreamMode::Relay).await?,
        );
        let proxy = stream_proxies
            .last_mut()
            .ok_or("MASQUE proxy owner missing")?;
        // A profile whose HTTP/2 settings carry no extended CONNECT order
        // cannot send one, whatever the route asks for.
        let mut http2 = chrome::v154_http2();
        http2.extended_connect_pseudo_header_order = None;
        http2.extended_connect_priority = None;
        let profile = ClientProfile::new(tls_settings())
            .with_http2(http2)
            .with_http3(masque_client_settings());
        let client = Client::builder(profile)
            .add_root_certificate_der(origin_identity.root_der.clone())
            .add_proxy_root_certificate_der(proxy_identity.root_der.clone())
            .route(Route::connect_udp(
                ConnectUdpProxy::new(&proxy.template())?.with_http2_transport(),
            ))
            .build()?;

        let error = client
            .get("https://127.0.0.1:9/")?
            .protocol(HttpProtocol::Http3)
            .send()
            .await
            .err()
            .ok_or("HTTP/2 leg without an extended CONNECT order was accepted")?;
        assert_eq!(error.kind(), RequestErrorKind::Proxy);
        assert_eq!(
            connect_udp_kind(&error),
            Some(ConnectUdpErrorKind::Configuration)
        );
        assert_eq!(proxy.connections(), 0);
        Ok(())
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    result
}

#[tokio::test]
async fn http1_leg_requires_a_101_upgrade_response() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;
        let mut client_owner = None;

        async {
            stream_proxies.push(
                MasqueStreamProxy::spawn(
                    &proxy_identity,
                    StreamLeg::Http1,
                    StreamMode::OkInsteadOfUpgrade,
                )
                .await?,
            );
            let proxy = stream_proxies
                .last_mut()
                .ok_or("MASQUE proxy owner missing")?;
            let route = ConnectUdpProxy::new(&proxy.template())?.with_http1_transport();
            let client = client_owner.insert(leg_client(&origin_identity, &proxy_identity, route)?);

            let error = client
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("a 200 response opened an HTTP/1.1 CONNECT-UDP tunnel")?;
            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(
                connect_udp_kind(&error),
                Some(ConnectUdpErrorKind::Protocol)
            );
            assert_eq!(proxy.requests().len(), 1);
            assert_eq!(origin.connections(), 0);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn tcp_leg_rejection_is_typed_with_status_without_fallback() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;

        async {
            for leg in [StreamLeg::Http1, StreamLeg::Http2] {
                stream_proxies.push(
                    MasqueStreamProxy::spawn(&proxy_identity, leg, StreamMode::Reject(403)).await?,
                );
                let proxy = stream_proxies
                    .last_mut()
                    .ok_or("MASQUE proxy owner missing")?;
                let client = leg_client(
                    &origin_identity,
                    &proxy_identity,
                    leg_proxy(&proxy.template(), leg)?,
                )?;

                let error = client
                    .get(&origin.uri("/"))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await
                    .err()
                    .ok_or("rejected CONNECT-UDP request succeeded")?;
                assert_eq!(error.kind(), RequestErrorKind::Proxy);
                let rejection =
                    connect_udp_error(&error).ok_or("rejection lost its typed source")?;
                assert_eq!(rejection.kind(), ConnectUdpErrorKind::Rejected, "{leg:?}");
                assert_eq!(rejection.status(), Some(StatusCode::FORBIDDEN));
                assert_eq!(proxy.requests().len(), 1);
                assert_eq!(proxy.connections(), 1);
            }
            assert_eq!(origin.connections(), 0);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn proxy_alpn_mismatch_is_typed_without_protocol_fallback() -> TestResult<()> {
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        for (leg, served_alpn) in [
            (StreamLeg::Http1, tls_support::H2_ALPN),
            (StreamLeg::Http2, tls_support::H1_ALPN),
        ] {
            // Each proxy speaks the other leg, so only ALPN can disagree.
            stream_proxies.push(
                MasqueStreamProxy::spawn_with_alpn(
                    &proxy_identity,
                    match leg {
                        StreamLeg::Http1 => StreamLeg::Http2,
                        StreamLeg::Http2 => StreamLeg::Http1,
                    },
                    StreamMode::Relay,
                    served_alpn,
                )
                .await?,
            );
            let proxy = stream_proxies
                .last_mut()
                .ok_or("MASQUE proxy owner missing")?;
            let client = leg_client(
                &origin_identity,
                &proxy_identity,
                leg_proxy(&proxy.template(), leg)?,
            )?;

            let error = client
                .get("https://127.0.0.1:9/")?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("mismatched proxy ALPN was accepted")?;
            assert_eq!(error.kind(), RequestErrorKind::Proxy);
            assert_eq!(
                connect_udp_kind(&error),
                Some(ConnectUdpErrorKind::UnsupportedProtocol),
                "{leg:?}"
            );
            assert!(proxy.requests().is_empty());
            assert_eq!(proxy.connections(), 1);
        }
        Ok(())
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    result
}

#[tokio::test]
async fn basic_auth_replays_once_on_a_fresh_connection_for_each_leg() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;
        let mut loop_client_owners = Vec::new();
        let mut proxy_owner = None;
        let mut client_owner = None;

        async {
            let authorization = b"Basic cHJveHktdXNlcjpwcm94eS1zZWNyZXQ=".to_vec();

            for leg in [StreamLeg::Http1, StreamLeg::Http2] {
                stream_proxies.push(
                    MasqueStreamProxy::spawn(&proxy_identity, leg, StreamMode::Challenge).await?,
                );
                let proxy = stream_proxies
                    .last_mut()
                    .ok_or("MASQUE proxy owner missing")?;
                let route = leg_proxy(&proxy.template(), leg)?
                    .header(RequestHeader::new("x-masque-client", "phantom"))
                    .with_basic_auth("proxy-user", "proxy-secret")?;
                let client = leg_client(&origin_identity, &proxy_identity, route)?;
                loop_client_owners.push(client.clone());

                let response = client
                    .get(&origin.uri("/authorized"))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await?;
                assert_eq!(
                    response.into_body().collect().await?.to_bytes(),
                    "/authorized"
                );
                let requests = proxy.requests();
                let [anonymous, authorized] = requests.as_slice() else {
                    return Err("proxy did not observe exactly one replay".into());
                };
                assert!(
                    !anonymous
                        .fields
                        .iter()
                        .any(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization")),
                    "{leg:?}"
                );
                let (name, value) = authorized.fields.last().ok_or("replay has no fields")?;
                assert!(name.eq_ignore_ascii_case("proxy-authorization"), "{leg:?}");
                assert_eq!(value, &authorization);
                assert_eq!(proxy.connections(), 2, "{leg:?}");
            }

            let proxy =
                proxy_owner.insert(MasqueProxy::spawn(&proxy_identity, ProxyMode::Challenge)?);
            let route = ConnectUdpProxy::new(&proxy.template())?
                .header(RequestHeader::new("x-masque-client", "phantom"))
                .with_basic_auth("proxy-user", "proxy-secret")?;
            let client = client_owner.insert(
                client_builder(&origin_identity, &proxy_identity)
                    .route(Route::connect_udp(route))
                    .build()?,
            );
            let response = client
                .get(&origin.uri("/h3-authorized"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await?;
            assert_eq!(
                response.into_body().collect().await?.to_bytes(),
                "/h3-authorized"
            );
            let requests = proxy.requests();
            let [anonymous, authorized] = requests.as_slice() else {
                return Err("H3 proxy did not observe exactly one replay".into());
            };
            assert!(anonymous.sensitive.is_empty());
            assert_eq!(
                authorized.fields,
                [
                    ("capsule-protocol".to_owned(), b"?1".to_vec()),
                    ("x-masque-client".to_owned(), b"phantom".to_vec()),
                    ("proxy-authorization".to_owned(), authorization.clone()),
                ]
            );
            // QPACK carried the credential as a never-indexed literal.
            assert_eq!(authorized.sensitive, ["proxy-authorization"]);
            assert_eq!(proxy.connections(), 2);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn second_407_is_authentication_rejected_on_every_leg() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;

        async {
            let mut outcomes = Vec::new();
            for leg in [StreamLeg::Http1, StreamLeg::Http2] {
                stream_proxies.push(
                    MasqueStreamProxy::spawn(&proxy_identity, leg, StreamMode::AlwaysChallenge)
                        .await?,
                );
                let proxy = stream_proxies
                    .last_mut()
                    .ok_or("MASQUE proxy owner missing")?;
                let route = leg_proxy(&proxy.template(), leg)?.with_basic_auth("user", "wrong")?;
                let client = leg_client(&origin_identity, &proxy_identity, route)?;
                let error = client
                    .get(&origin.uri("/"))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await
                    .err()
                    .ok_or("second 407 was accepted")?;
                outcomes.push((error, proxy.requests().len(), proxy.connections()));
            }
            let proxy = MasqueProxy::spawn(&proxy_identity, ProxyMode::AlwaysChallenge)?;
            let route =
                ConnectUdpProxy::new(&proxy.template())?.with_basic_auth("user", "wrong")?;
            let client = client_builder(&origin_identity, &proxy_identity)
                .route(Route::connect_udp(route))
                .build()?;
            let error = client
                .get(&origin.uri("/"))?
                .protocol(HttpProtocol::Http3)
                .send()
                .await
                .err()
                .ok_or("second 407 was accepted over HTTP/3")?;
            outcomes.push((error, proxy.requests().len(), proxy.connections()));

            for (error, requests, connections) in outcomes {
                assert_eq!(error.kind(), RequestErrorKind::Proxy);
                let rejection =
                    connect_udp_error(&error).ok_or("authentication lost its typed source")?;
                assert_eq!(rejection.kind(), ConnectUdpErrorKind::Authentication);
                assert_eq!(
                    rejection.status(),
                    Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                );
                assert_eq!(requests, 2);
                assert_eq!(connections, 2);
            }
            assert_eq!(origin.connections(), 0);
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

#[tokio::test]
async fn challenge_without_credentials_is_a_407_rejection() -> TestResult<()> {
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        stream_proxies.push(
            MasqueStreamProxy::spawn(&proxy_identity, StreamLeg::Http1, StreamMode::Challenge)
                .await?,
        );
        let proxy = stream_proxies
            .last_mut()
            .ok_or("MASQUE proxy owner missing")?;
        let route = ConnectUdpProxy::new(&proxy.template())?.with_http1_transport();
        let client = leg_client(&origin_identity, &proxy_identity, route)?;

        let error = client
            .get("https://127.0.0.1:9/")?
            .protocol(HttpProtocol::Http3)
            .send()
            .await
            .err()
            .ok_or("challenge without credentials succeeded")?;
        let rejection = connect_udp_error(&error).ok_or("rejection lost its typed source")?;
        assert_eq!(rejection.kind(), ConnectUdpErrorKind::Rejected);
        assert_eq!(
            rejection.status(),
            Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        );
        assert_eq!(proxy.requests().len(), 1);
        assert_eq!(proxy.connections(), 1);
        Ok(())
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    result
}

#[tokio::test]
async fn authenticated_leg_diagnostics_exclude_credentials() -> TestResult<()> {
    let mut origins = Vec::new();
    let mut stream_proxies = Vec::new();
    let primary = bounded(async {
        let (origin_identity, proxy_identity) = identities()?;
        origins.push(Origin::spawn(&origin_identity)?);
        let origin = origins.last_mut().ok_or("MASQUE origin owner missing")?;
        let mut client_owner = None;

        async {
            stream_proxies.push(
                MasqueStreamProxy::spawn(&proxy_identity, StreamLeg::Http1, StreamMode::Challenge)
                    .await?,
            );
            let proxy = stream_proxies
                .last_mut()
                .ok_or("MASQUE proxy owner missing")?;
            let route = ConnectUdpProxy::new(&proxy.template())?
                .with_http1_transport()
                .with_basic_auth("diagnostic-user", "diagnostic-secret")?;
            assert!(!format!("{route:?}").contains("diagnostic"));
            let client = client_owner.insert(leg_client(&origin_identity, &proxy_identity, route)?);
            let capture = FieldCapture::default();

            let body = async {
                let response = client
                    .get(&origin.uri("/diagnostics"))?
                    .protocol(HttpProtocol::Http3)
                    .send()
                    .await?;
                Ok::<_, RequestError>(response.into_body().collect().await?.to_bytes())
            }
            .with_subscriber(capture.dispatch())
            .await?;
            assert_eq!(body, "/diagnostics");
            assert!(!format!("{client:?}").contains("diagnostic-"));

            assert_eq!(
                capture.values("proxy.connect_udp", "proxy_leg"),
                ["http/1.1"]
            );
            assert_eq!(
                capture.values("proxy.connect_udp", "status"),
                ["407", "101"]
            );
            assert_eq!(
                capture.values("proxy.connect_udp", "authentication_retry"),
                ["false", "true"]
            );
            assert_eq!(capture.values("proxy.connect_udp", "outcome"), ["accepted"]);
            let recorded = capture.all_values();
            for secret in ["diagnostic-user", "diagnostic-secret", "ZGlhZ25vc3RpYy"] {
                assert!(
                    !recorded.iter().any(|value| value.contains(secret)),
                    "diagnostics recorded {secret}"
                );
            }
            Ok(())
        }
        .await
    })
    .await;

    let mut result = primary;
    for proxy in &mut stream_proxies {
        result = finish_with_cleanup(result, proxy.shutdown().await);
    }
    for origin in origins {
        result = finish_with_cleanup(result, origin.finish().await);
    }
    result
}

/// Every client capsule is a Context ID zero DATAGRAM capsule, and the first
/// carries a full 1200-byte inner Initial.
fn assert_capsule_framing(capsules: &[(u64, Option<u64>, usize)]) -> TestResult<()> {
    let (_, _, first_len) = capsules.first().ok_or("client sent no capsules")?;
    assert!(*first_len > 1200, "first capsule has {first_len} bytes");
    assert!(
        capsules
            .iter()
            .all(|(capsule_type, context, _)| *capsule_type == 0 && *context == Some(0)),
        "{capsules:?}"
    );
    Ok(())
}

fn leg_proxy(template: &str, leg: StreamLeg) -> TestResult<ConnectUdpProxy> {
    let proxy = ConnectUdpProxy::new(template)?;
    Ok(match leg {
        StreamLeg::Http1 => proxy.with_http1_transport(),
        StreamLeg::Http2 => proxy.with_http2_transport(),
    })
}

/// A client whose HTTP/2 profile can send extended CONNECT to a proxy.
fn leg_client(
    origin: &TestIdentity,
    proxy: &TestIdentity,
    route: ConnectUdpProxy,
) -> TestResult<Client> {
    let mut http2 = chrome::v154_http2();
    http2.extended_connect_pseudo_header_order = Some(vec![
        Http2PseudoHeader::Method,
        Http2PseudoHeader::Protocol,
        Http2PseudoHeader::Authority,
        Http2PseudoHeader::Scheme,
        Http2PseudoHeader::Path,
    ]);
    let profile = ClientProfile::new(tls_settings())
        .with_http2(http2)
        .with_http3(masque_client_settings());
    Ok(Client::builder(profile)
        .add_root_certificate_der(origin.root_der.clone())
        .add_proxy_root_certificate_der(proxy.root_der.clone())
        .route(Route::connect_udp(route))
        .build()?)
}

fn identities() -> TestResult<(TestIdentity, TestIdentity)> {
    Ok((TestIdentity::generate()?, TestIdentity::generate()?))
}

fn profile() -> ClientProfile {
    ClientProfile::new(tls_settings())
        .with_http2(chrome::v154_http2())
        .with_http3(masque_client_settings())
}

fn client_builder(origin: &TestIdentity, proxy: &TestIdentity) -> ClientBuilder {
    Client::builder(profile())
        .add_root_certificate_der(origin.root_der.clone())
        .add_proxy_root_certificate_der(proxy.root_der.clone())
}

fn client(origin: &TestIdentity, proxy: &TestIdentity, masque: &MasqueProxy) -> TestResult<Client> {
    Ok(client_builder(origin, proxy)
        .route(Route::connect_udp(ConnectUdpProxy::new(
            &masque.template(),
        )?))
        .build()?)
}

fn connect_udp_error(error: &RequestError) -> Option<&ConnectUdpError> {
    let mut current = error.source();
    while let Some(source) = current {
        if let Some(error) = source.downcast_ref::<ConnectUdpError>() {
            return Some(error);
        }
        current = source.source();
    }
    None
}

fn connect_udp_kind(error: &RequestError) -> Option<ConnectUdpErrorKind> {
    connect_udp_error(error).map(ConnectUdpError::kind)
}

async fn bounded<F>(future: F) -> TestResult<()>
where
    F: Future<Output = TestResult<()>>,
{
    timeout(Duration::from_secs(30), future)
        .await
        .map_err(|source| {
            ConnectUdpDeadline::new("CONNECT-UDP integration test exceeded its deadline", source)
        })?
}

#[derive(Debug)]
struct ConnectUdpDeadline {
    operation: &'static str,
    source: tokio::time::error::Elapsed,
}

impl ConnectUdpDeadline {
    fn new(operation: &'static str, source: tokio::time::error::Elapsed) -> Self {
        Self { operation, source }
    }
}

impl fmt::Display for ConnectUdpDeadline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.operation, self.source)
    }
}

impl StdError for ConnectUdpDeadline {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.source)
    }
}

fn observed_zero_request_retries(subscriber: &OutcomeSubscriber) -> bool {
    subscriber.outcomes_for("client.request") == ["error"]
        && subscriber
            .retries_performed_for("client.request")
            .iter()
            .all(|retries| *retries == 0)
}

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// HTTP/3 origin that answers each request with its path; `/stall` sends a
/// partial body and never finishes.
struct Origin {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    responses: Arc<AtomicUsize>,
    /// The client certificate each connection presented, if any.
    presented: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    endpoint: quinn::Endpoint,
    stop: watch::Sender<bool>,
    expected_certificate_alert: Option<quinn::TransportErrorCode>,
    task: JoinHandle<Vec<Box<dyn StdError + Send + Sync>>>,
}

impl Origin {
    fn spawn(identity: &TestIdentity) -> TestResult<Self> {
        Ok(Self::serve(server_endpoint(identity)?))
    }

    fn serve((address, endpoint): (SocketAddr, quinn::Endpoint)) -> Self {
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let responses = Arc::new(AtomicUsize::new(0));
        let presented = Arc::new(Mutex::new(Vec::new()));
        let observations = OriginObservations {
            connections: Arc::clone(&connections),
            requests: Arc::clone(&requests),
            responses: Arc::clone(&responses),
            presented: Arc::clone(&presented),
        };
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(origin_tasks::listen(
            endpoint.clone(),
            observations,
            receiver,
        ));
        Self {
            address,
            connections,
            requests,
            responses,
            presented,
            endpoint,
            stop,
            expected_certificate_alert: None,
            task,
        }
    }

    fn expect_certificate_rejection(&mut self, error: &RequestError) -> TestResult<()> {
        let mut cause: &(dyn StdError + 'static) = error;
        loop {
            if let Some(quinn::ConnectionError::TransportError(error)) =
                cause.downcast_ref::<quinn::ConnectionError>()
            {
                // These deliberate trust failures must carry certificate_unknown
                // or unknown_ca; retain the exact alert this client sent.
                if error.code == quinn::TransportErrorCode::crypto(46)
                    || error.code == quinn::TransportErrorCode::crypto(48)
                {
                    self.expected_certificate_alert = Some(error.code);
                    return Ok(());
                }
            }

            cause = cause
                .source()
                .ok_or("origin trust test lost its concrete certificate alert")?;
        }
    }

    async fn finish(mut self) -> TestResult<()> {
        self.stop.send_modify(|stop| *stop = true);
        self.endpoint.close(0_u32.into(), b"test origin stopped");
        let joined = timeout(TEST_TIMEOUT, &mut self.task)
            .await
            .map_err(|error| origin_tasks::context("origin task completion deadline", error))?;
        let failures =
            joined.map_err(|error| origin_tasks::context("origin listener task", error))?;

        let mut result = Ok(());
        for error in failures {
            if self.expected_certificate_alert.is_some_and(|expected| {
                let mut cause: &(dyn StdError + 'static) = error.as_ref();
                loop {
                    if matches!(cause.downcast_ref::<quinn::ConnectionError>(),
                        Some(quinn::ConnectionError::ConnectionClosed(close)) if close.error_code == expected)
                    {
                        return true;
                    }
                    let Some(source) = cause.source() else { return false };
                    cause = source;
                }
            }) {
                continue;
            }
            result = finish_with_cleanup(result, Err(error));
        }
        result
    }

    fn uri(&self, path: &str) -> String {
        format!("https://{}{path}", self.address)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn presented(&self) -> Vec<Option<Vec<u8>>> {
        self.presented
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.endpoint
            .close(0_u32.into(), b"test origin owner dropped");
        self.task.abort();
    }
}

#[derive(Clone)]
struct OriginObservations {
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    responses: Arc<AtomicUsize>,
    presented: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
}

struct ActiveResponse(Arc<AtomicUsize>);

impl ActiveResponse {
    fn new(responses: Arc<AtomicUsize>) -> Self {
        responses.fetch_add(1, Ordering::SeqCst);
        Self(responses)
    }
}

impl Drop for ActiveResponse {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn respond(mut stream: ServerStream, path: String) -> TestResult<()> {
    stream
        .send_response(Response::builder().status(StatusCode::OK).body(())?)
        .await?;
    if path == "/stall" {
        stream.send_data(Bytes::from_static(b"partial")).await?;
        std::future::pending::<()>().await;
    }
    stream.send_data(Bytes::from(path)).await?;
    stream.finish().await?;
    Ok(())
}

/// Records every span and event field value as text.
#[derive(Clone, Default)]
struct FieldCapture {
    next_id: Arc<AtomicU64>,
    state: Arc<Mutex<CaptureState>>,
}

#[derive(Default)]
struct CaptureState {
    names: Vec<(u64, &'static str)>,
    values: Vec<(&'static str, String, String)>,
}

impl FieldCapture {
    fn dispatch(&self) -> Dispatch {
        // Installs the shared dynamic-interest fallback once per process.
        let _ = OutcomeSubscriber::default().dispatch();
        let dispatch = Dispatch::new(self.clone());
        tracing::callsite::rebuild_interest_cache();
        dispatch
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CaptureState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn values(&self, span: &str, field: &str) -> Vec<String> {
        self.lock()
            .values
            .iter()
            .filter(|(name, key, _)| *name == span && key == field)
            .map(|(_, _, value)| value.clone())
            .collect()
    }

    fn all_values(&self) -> Vec<String> {
        self.lock()
            .values
            .iter()
            .map(|(_, _, value)| value.clone())
            .collect()
    }

    fn record(&self, name: &'static str, visitor: FieldVisitor) {
        self.lock().values.extend(
            visitor
                .fields
                .into_iter()
                .map(|(key, value)| (name, key, value)),
        );
    }

    fn span_name(&self, id: &Id) -> &'static str {
        self.lock()
            .names
            .iter()
            .find(|(candidate, _)| *candidate == id.into_u64())
            .map_or("", |(_, name)| name)
    }
}

impl Subscriber for FieldCapture {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, attributes: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let name = attributes.metadata().name();
        self.lock().names.push((id, name));
        let mut visitor = FieldVisitor::default();
        attributes.record(&mut visitor);
        self.record(name, visitor);
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut visitor = FieldVisitor::default();
        values.record(&mut visitor);
        let name = self.span_name(span);
        FieldCapture::record(self, name, visitor);
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        FieldCapture::record(self, event.metadata().name(), visitor);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct FieldVisitor {
    fields: Vec<(String, String)>,
}

impl Visit for FieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .push((field.name().to_owned(), value.to_owned()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .push((field.name().to_owned(), format!("{value:?}")));
    }
}

#[cfg(test)]
mod observation_contract;

#[cfg(test)]
mod origin_ownership;

#[cfg(test)]
mod origin_failures;
