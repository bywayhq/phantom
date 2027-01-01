//! OkHttp on Android: the recipe against the platform stack's ClientHello.

use phantom_profile::browser::okhttp;

use super::{
    capture_client_hello_from_server_name, client_hello_fixture, firefox::assert_stable_vectors,
};
use crate::tls::test_support::TestResult;

const ANDROID_17_FIXTURE: &str = include_str!(concat!(
    "../../../../../fixtures/tls/okhttp-android/5.5.1/",
    "android-17-emulator/client-hello.txt"
));
const ANDROID_15_FIXTURE: &str = include_str!(concat!(
    "../../../../../fixtures/tls/okhttp-android/5.5.1/",
    "android-15-emulator/client-hello.txt"
));
const SERVER_NAME: &str = "server.phantom.test";

#[tokio::test]
async fn okhttp_tls_recipe_matches_android_15_and_17_captures() -> TestResult<()> {
    let actual =
        capture_client_hello_from_server_name(&okhttp::v5_android_tcp_tls(), SERVER_NAME).await?;
    for fixture in [ANDROID_17_FIXTURE, ANDROID_15_FIXTURE] {
        let expected = client_hello_fixture::capture(fixture).await?;

        assert_eq!(actual.records().len(), expected.records().len());
        for (actual, expected) in actual.records().iter().zip(expected.records()) {
            assert_eq!(actual.content_type(), expected.content_type());
            assert_eq!(actual.legacy_version(), expected.legacy_version());
            // Includes the padding extension that brings the record to 517.
            assert_eq!(actual.wire_bytes().len(), expected.wire_bytes().len());
        }

        let (actual, expected) = (actual.summary()?, expected.summary()?);
        assert_stable_vectors(&actual, &expected);
        assert_eq!(actual.server_name(), expected.server_name());
        assert_eq!(actual.alpn_protocols(), expected.alpn_protocols());
        assert_eq!(actual.extension_types(), expected.extension_types());
        assert_eq!(
            actual.extension_layout().collect::<Vec<_>>(),
            expected.extension_layout().collect::<Vec<_>>()
        );
    }
    Ok(())
}
