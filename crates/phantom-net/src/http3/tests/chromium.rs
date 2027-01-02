//! Chromium's QUIC first flight against retained captures.

use std::net::{Ipv4Addr, Ipv6Addr};

use phantom_profile::browser::chrome;
use tokio::time::timeout;

use super::{
    TestResult,
    firefox::{captured_initial_datagram, first_flight_of},
    server_endpoint,
};
use crate::{
    http3::Http3Connector,
    tls::test_support::{TEST_SERVER_NAME, TEST_TIMEOUT, TestIdentity},
};

const SNAPSHOT: &str = include_str!(
    "../../../../../fixtures/snapshots/catalog/44c84717b42063424b19c87813c5dc49c54ae8286b328da45180651c6f39f246/samples/snapshot-1.txt"
);

fn connector() -> TestResult<Http3Connector> {
    Ok(Http3Connector::new_with_additional_roots(
        &chrome::v154_quic_tls(),
        &chrome::v154_quic(),
        &chrome::v154_http3(),
        &chrome::v154_http3_request(),
        [TestIdentity::generate()?.root_der()],
    )?)
}

/// Chrome 159 starts with 1250-byte Initial datagrams and an 8-byte Destination
/// Connection ID.
#[tokio::test(flavor = "current_thread")]
async fn chromium_initial_datagrams_match_the_capture() -> TestResult<()> {
    let actual = first_flight_of(connector()?, (Ipv4Addr::LOCALHOST, 0).into()).await?;
    for (index, actual) in actual.iter().enumerate() {
        assert_eq!(*actual, captured_initial_datagram(SNAPSHOT, index)?);
    }
    Ok(())
}

/// Chromium keeps one UDP payload size for both address families
/// (`net/quic/quic_session_pool.cc`, `CreateSessionHelper`, at tag
/// `159.0.8154.59`). No capture covers IPv6.
#[tokio::test(flavor = "current_thread")]
async fn chromium_initial_datagrams_keep_their_size_over_ipv6() -> TestResult<()> {
    let actual = first_flight_of(connector()?, (Ipv6Addr::LOCALHOST, 0).into()).await?;
    assert!(
        actual
            .iter()
            .all(|datagram| (datagram.0, datagram.2) == (1_250, 8)),
        "{actual:?}"
    );
    Ok(())
}

/// A BoringSSL server reassembles a scrambled ClientHello, which the recipe's
/// post-quantum key share spreads over two Initial packets.
#[tokio::test(flavor = "current_thread")]
async fn scrambled_chromium_initials_complete_a_handshake() -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let quic = chrome::v154_quic();
    assert!(quic.scramble_initials);
    assert!(quic.quiche_packet_numbers);
    let build = || {
        Http3Connector::new_with_additional_roots(
            &chrome::v154_quic_tls(),
            &quic,
            &chrome::v154_http3(),
            &chrome::v154_http3_request(),
            [identity.root_der()],
        )
    };
    let first = first_flight_of(build()?, (Ipv4Addr::LOCALHOST, 0).into()).await?;
    let connector = build()?;
    assert!(
        first.iter().all(|datagram| datagram.0 == 1_250),
        "{first:?}"
    );

    // The layout is drawn per connection, so connect several times.
    for _ in 0..8 {
        let (address, endpoint) = server_endpoint(&identity)?;
        let server = async {
            let connection = endpoint.accept().await.ok_or("endpoint closed")?.await?;
            TestResult::Ok(connection)
        };
        let client = async {
            let connection = timeout(
                TEST_TIMEOUT,
                connector.connect(
                    crate::route::DatagramRoute::Direct(crate::route::Endpoint {
                        host: "127.0.0.1",
                        port: address.port(),
                    }),
                    TEST_SERVER_NAME,
                ),
            )
            .await??;
            TestResult::Ok(connection)
        };
        let _both = timeout(TEST_TIMEOUT, async { tokio::try_join!(client, server) }).await??;
    }
    Ok(())
}
