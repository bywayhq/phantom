//! Chromium's QUIC first flight against retained captures.

use std::net::{Ipv4Addr, Ipv6Addr};

use phantom_profile::browser::chrome;

use super::{
    TestResult,
    firefox::{captured_initial_datagram, first_flight_of},
};
use crate::{http3::Http3Connector, tls::test_support::TestIdentity};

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
